import dotenv from 'dotenv';
dotenv.config();

import { randomUUID } from 'crypto';
import { readFileSync, statSync } from 'fs';
import { basename, resolve } from 'path';

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';

import {
  sendMail,
  buildRecipients,
  buildAttachment,
  GraphMessage,
} from './graph/graphClient';

// =============================================================================
// Session-level state
// =============================================================================

const SESSION_EMAIL_LIMIT = 10;
let sessionEmailCount = 0;

/**
 * An in-memory draft stores the composed payload between compose_email and
 * send_draft. The attachment path is stored as an already-resolved absolute
 * path so that the relative-vs-cwd ambiguity cannot affect send_draft later.
 */
interface DraftPayload {
  to: string[];
  subject: string;
  body: string;
  /** Absolute path resolved at compose time, or undefined if no attachment. */
  attachmentPath: string | undefined;
  /** Unix ms timestamp — useful for diagnosing stale drafts in logs. */
  createdAt: number;
}

const drafts = new Map<string, DraftPayload>();

// =============================================================================
// Validation helpers
// =============================================================================

/**
 * Validates a single email address against RFC 5321 practical constraints.
 *
 * The regex enforces:
 *   - Non-empty local part containing only printable non-whitespace chars
 *   - Exactly one @ sign
 *   - Domain with at least one dot, each label 1–63 chars of [a-z0-9-]
 *   - TLD of at least two characters
 *
 * This catches `a@b` (no TLD), `@domain.com` (empty local), and
 * `user @domain.com` (whitespace) while accepting all real-world addresses.
 * True RFC 5322 compliance would require a much larger automaton; this regex
 * is intentionally practical rather than exhaustive.
 */
const EMAIL_RE =
  /^[^\s@]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$/;

function validateEmails(addresses: string[]): void {
  if (addresses.length === 0) {
    throw new Error('At least one recipient address is required.');
  }
  for (const raw of addresses) {
    const addr = raw.trim();
    if (!EMAIL_RE.test(addr)) {
      throw new Error(
        `"${addr}" is not a valid email address. ` +
          'Expected format: localpart@domain.tld'
      );
    }
  }
}

function validateSubject(subject: string): void {
  if (!subject || subject.trim().length === 0) {
    throw new Error('Subject cannot be empty.');
  }
  // RFC 2822 recommends lines ≤ 998 characters.
  if (subject.length > 998) {
    throw new Error(
      `Subject is ${subject.length} characters; the maximum is 998.`
    );
  }
}

function validateBody(body: string): void {
  if (!body || body.trim().length === 0) {
    throw new Error('Body cannot be empty.');
  }
}

/**
 * Resolves `inputPath` to an absolute path, verifies the file exists and is
 * a regular file, and checks that its size does not exceed 25 MB.
 *
 * Validation is intentionally done at compose time so that problems with the
 * attachment surface immediately — before the user sees the preview and
 * before any network call is attempted.
 *
 * Returns the resolved absolute path so the caller can store it, guaranteeing
 * that send_draft uses the same file regardless of any cwd changes.
 *
 * 25 MB is the traditional Exchange/Outlook attachment ceiling. Graph's inline
 * attachment limit (base64 in JSON body) is actually ~3 MB for reliability,
 * but Outlook supports up to 25 MB via the upload session API. We enforce 25 MB
 * as the user-visible limit and note the practical Graph constraint in the error.
 */
const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024; // 25 MB

function resolveAndValidateAttachment(inputPath: string): string {
  const absolutePath = resolve(inputPath);

  let size: number;
  let isFile: boolean;
  try {
    const stat = statSync(absolutePath);
    size = stat.size;
    isFile = stat.isFile();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new Error(`Attachment not found: "${absolutePath}"`);
    }
    if (code === 'EACCES') {
      throw new Error(`Permission denied reading attachment: "${absolutePath}"`);
    }
    throw new Error(
      `Cannot access attachment "${absolutePath}": ${String(err)}`
    );
  }

  if (!isFile) {
    throw new Error(
      `Attachment path is not a regular file: "${absolutePath}". ` +
        'Directories and special files cannot be attached.'
    );
  }

  if (size > MAX_ATTACHMENT_BYTES) {
    const sizeMB = (size / (1024 * 1024)).toFixed(2);
    throw new Error(
      `Attachment is ${sizeMB} MB, which exceeds the 25 MB limit. ` +
        'Note: Microsoft Graph inline attachments are reliable up to ~3 MB; ' +
        'larger files require an upload session.'
    );
  }

  return absolutePath;
}

// =============================================================================
// MCP server
// =============================================================================

const server = new Server(
  { name: 'outlook-mcp', version: '1.0.0' },
  { capabilities: { tools: {} } }
);

// ---------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'compose_email',
      description:
        'Validates recipients, subject, body, and (if provided) attachment path and size. ' +
        'Stores the payload in memory keyed by a UUID draft_id and returns a formatted ' +
        'preview. Does NOT send anything — call send_draft with the draft_id to deliver.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
      },
      inputSchema: {
        type: 'object' as const,
        properties: {
          to: {
            type: 'array',
            items: { type: 'string' },
            description:
              'One or more recipient email addresses (e.g. ["user@unc.edu"]).',
            minItems: 1,
          },
          subject: {
            type: 'string',
            description: 'Email subject line (max 998 characters).',
          },
          body: {
            type: 'string',
            description: 'Plain-text body of the email.',
          },
          attachment_path: {
            type: 'string',
            description:
              'Optional absolute or relative path to a file to attach (max 25 MB).',
          },
        },
        required: ['to', 'subject', 'body'],
        additionalProperties: false,
      },
    },
    {
      name: 'send_draft',
      description:
        'Looks up the draft by draft_id, reads any attachment from disk, base64-encodes it, ' +
        'and POSTs to /me/sendMail via the Microsoft Graph API. ' +
        'This action is irreversible — the email will be delivered to the recipients. ' +
        `Maximum ${SESSION_EMAIL_LIMIT} sends per server session.`,
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
      },
      inputSchema: {
        type: 'object' as const,
        properties: {
          draft_id: {
            type: 'string',
            description: 'The UUID returned by compose_email.',
          },
        },
        required: ['draft_id'],
        additionalProperties: false,
      },
    },
  ],
}));

// ---------------------------------------------------------------------------
// Tool handlers
// ---------------------------------------------------------------------------

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  // -------------------------------------------------------------------------
  // compose_email
  // -------------------------------------------------------------------------
  if (name === 'compose_email') {
    const raw = args as {
      to: string[];
      subject: string;
      body: string;
      attachment_path?: string;
    };

    // Validate all fields before touching the filesystem or allocating state.
    validateEmails(raw.to);
    validateSubject(raw.subject);
    validateBody(raw.body);

    // Resolve and validate the attachment at compose time.
    // Storing the absolute path means send_draft is immune to cwd changes.
    const attachmentPath = raw.attachment_path !== undefined
      ? resolveAndValidateAttachment(raw.attachment_path)
      : undefined;

    const draftId = randomUUID();
    const payload: DraftPayload = {
      to: raw.to.map((a) => a.trim()),
      subject: raw.subject.trim(),
      body: raw.body,
      attachmentPath,
      createdAt: Date.now(),
    };
    drafts.set(draftId, payload);

    // Build the preview string. Column widths are kept consistent so the
    // output is easy to scan in a monospace context (MCP clients, terminals).
    const attachmentLine = attachmentPath
      ? `Attachment : ${basename(attachmentPath)}`
      : 'Attachment : (none)';

    const preview = [
      '╔══════════════ EMAIL PREVIEW ══════════════╗',
      `  To         : ${payload.to.join(', ')}`,
      `  Subject    : ${payload.subject}`,
      `  ${attachmentLine}`,
      '  ── Body ───────────────────────────────────',
      ...payload.body.split('\n').map((line) => `  ${line}`),
      '  ───────────────────────────────────────────',
      `  Draft ID   : ${draftId}`,
      '╚═══════════════════════════════════════════╝',
      '',
      'Review the preview above, then call send_draft with the Draft ID to deliver.',
    ].join('\n');

    return { content: [{ type: 'text', text: preview }] };
  }

  // -------------------------------------------------------------------------
  // send_draft
  // -------------------------------------------------------------------------
  if (name === 'send_draft') {
    const { draft_id } = args as { draft_id: string };

    // Rate-limit check first — if the session is exhausted we reject everything.
    if (sessionEmailCount >= SESSION_EMAIL_LIMIT) {
      throw new Error(
        `Session email limit of ${SESSION_EMAIL_LIMIT} reached. ` +
          'Restart the MCP server to reset the counter.'
      );
    }

    const draft = drafts.get(draft_id);
    if (!draft) {
      throw new Error(
        `No draft found for ID "${draft_id}". ` +
          'It may have already been sent, or the server was restarted. ' +
          'Call compose_email again to create a new draft.'
      );
    }

    // Assemble the Graph message, reading the attachment from the absolute
    // path that was resolved and validated at compose time.
    const message: GraphMessage = {
      subject: draft.subject,
      body: { contentType: 'Text', content: draft.body },
      toRecipients: buildRecipients(draft.to),
    };

    if (draft.attachmentPath) {
      // The path was resolved and validated at compose time, but the file can
      // be moved or deleted in the window between compose and send. We catch
      // the OS error here and replace it with an actionable message that
      // names the file and tells the user exactly what to do next.
      let fileBuffer: Buffer;
      try {
        fileBuffer = readFileSync(draft.attachmentPath);
      } catch (err) {
        const fsCode = (err as NodeJS.ErrnoException).code;
        if (fsCode === 'ENOENT') {
          throw new Error(
            `Attachment no longer exists at the path recorded during compose:\n` +
              `  "${draft.attachmentPath}"\n` +
              'The file may have been moved or deleted. ' +
              'Call compose_email again with the current path.'
          );
        }
        if (fsCode === 'EACCES') {
          throw new Error(
            `Permission denied reading attachment at send time:\n` +
              `  "${draft.attachmentPath}"\n` +
              'Check file permissions, then call compose_email again.'
          );
        }
        throw new Error(
          `Failed to read attachment "${draft.attachmentPath}": ${String(err)}`
        );
      }
      const contentBytes = fileBuffer.toString('base64');
      message.attachments = [
        buildAttachment(basename(draft.attachmentPath), contentBytes),
      ];
    }

    // GraphClientError carries statusCode, graphCode, retryAfterSeconds, and
    // requestId — all already formatted into its message string by graphClient.
    // Plain errors (token refresh failure, network error) carry their own
    // messages. Either way, letting them propagate gives the MCP client the
    // full description without any lossy re-wrapping.
    await sendMail(message);

    // Only mutate state after a confirmed send — if Graph throws, the draft
    // stays in the Map so the user can retry.
    drafts.delete(draft_id);
    sessionEmailCount += 1;

    const remaining = SESSION_EMAIL_LIMIT - sessionEmailCount;
    const confirmation = [
      '✓ Email sent successfully.',
      `  To      : ${draft.to.join(', ')}`,
      `  Subject : ${draft.subject}`,
      draft.attachmentPath
        ? `  File    : ${basename(draft.attachmentPath)}`
        : '',
      `  Sent    : ${sessionEmailCount}/${SESSION_EMAIL_LIMIT} this session (${remaining} remaining)`,
    ]
      .filter(Boolean)
      .join('\n');

    return { content: [{ type: 'text', text: confirmation }] };
  }

  throw new Error(`Unknown tool: "${name}"`);
});

// =============================================================================
// Bootstrap
// =============================================================================

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write('Outlook MCP server running on stdio\n');
}

main().catch((err: unknown) => {
  process.stderr.write(`Fatal: ${String(err)}\n`);
  process.exit(1);
});
