import dotenv from 'dotenv';
dotenv.config();

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { v4 as uuidv4 } from 'uuid';
import { readFileSync } from 'fs';
import { basename, resolve } from 'path';
import { sendMail, buildRecipients, buildAttachment, GraphMessage } from './graph/graphClient';

// ---------------------------------------------------------------------------
// Session-level state
// ---------------------------------------------------------------------------

const SESSION_EMAIL_LIMIT = 10;
let sessionEmailCount = 0;

interface DraftPayload {
  to: string[];
  subject: string;
  body: string;
  attachmentPath?: string;
  createdAt: number;
}

const drafts = new Map<string, DraftPayload>();

// ---------------------------------------------------------------------------
// Input validation helpers
// ---------------------------------------------------------------------------

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateEmails(addresses: string[]): void {
  if (addresses.length === 0) {
    throw new Error('At least one recipient is required');
  }
  for (const addr of addresses) {
    if (!EMAIL_RE.test(addr.trim())) {
      throw new Error(`Invalid email address: "${addr}"`);
    }
  }
}

function validateSubject(subject: string): void {
  if (!subject || subject.trim().length === 0) {
    throw new Error('Subject cannot be empty');
  }
  if (subject.length > 998) {
    throw new Error('Subject exceeds maximum length of 998 characters');
  }
}

function validateBody(body: string): void {
  if (!body || body.trim().length === 0) {
    throw new Error('Body cannot be empty');
  }
}

// ---------------------------------------------------------------------------
// MCP Server
// ---------------------------------------------------------------------------

const server = new Server(
  { name: 'outlook-mcp', version: '1.0.0' },
  { capabilities: { tools: {} } }
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'compose_email',
      description:
        'Validates inputs, builds a preview of the email, and stores the payload in memory ' +
        'with a unique draft_id. Does NOT send anything — use send_draft to actually send.',
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
      },
      inputSchema: {
        type: 'object',
        properties: {
          to: {
            type: 'array',
            items: { type: 'string' },
            description: 'List of recipient email addresses',
            minItems: 1,
          },
          subject: {
            type: 'string',
            description: 'Email subject line',
          },
          body: {
            type: 'string',
            description: 'Plain-text body of the email',
          },
          attachment_path: {
            type: 'string',
            description: 'Optional absolute path to a file to attach',
          },
        },
        required: ['to', 'subject', 'body'],
        additionalProperties: false,
      },
    },
    {
      name: 'send_draft',
      description:
        'Reads the stored draft by draft_id, loads any attachment from disk, ' +
        'base64-encodes it, and POSTs to the Microsoft Graph /me/sendMail endpoint. ' +
        'This action is irreversible — the email will be delivered.',
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
      },
      inputSchema: {
        type: 'object',
        properties: {
          draft_id: {
            type: 'string',
            description: 'The draft_id returned by compose_email',
          },
        },
        required: ['draft_id'],
        additionalProperties: false,
      },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  if (name === 'compose_email') {
    const { to, subject, body, attachment_path } = args as {
      to: string[];
      subject: string;
      body: string;
      attachment_path?: string;
    };

    validateEmails(to);
    validateSubject(subject);
    validateBody(body);

    const draftId = uuidv4();
    const payload: DraftPayload = {
      to,
      subject: subject.trim(),
      body,
      attachmentPath: attachment_path,
      createdAt: Date.now(),
    };
    drafts.set(draftId, payload);

    const preview = [
      '=== EMAIL PREVIEW ===',
      `To:       ${to.join(', ')}`,
      `Subject:  ${subject.trim()}`,
      'Body:',
      '---',
      body,
      '---',
      attachment_path
        ? `Attachment: ${basename(attachment_path)}`
        : 'Attachment: (none)',
      '',
      `Draft ID: ${draftId}`,
      '=====================',
      '',
      'Call send_draft with the Draft ID above to deliver this email.',
    ].join('\n');

    return {
      content: [{ type: 'text', text: preview }],
    };
  }

  if (name === 'send_draft') {
    const { draft_id } = args as { draft_id: string };

    if (sessionEmailCount >= SESSION_EMAIL_LIMIT) {
      throw new Error(
        `Session email limit reached (${SESSION_EMAIL_LIMIT}). Restart the server to reset.`
      );
    }

    const draft = drafts.get(draft_id);
    if (!draft) {
      throw new Error(
        `Draft not found: "${draft_id}". It may have already been sent or the server was restarted.`
      );
    }

    const message: GraphMessage = {
      subject: draft.subject,
      body: { contentType: 'Text', content: draft.body },
      toRecipients: buildRecipients(draft.to),
    };

    if (draft.attachmentPath) {
      const absolutePath = resolve(draft.attachmentPath);
      const fileBuffer = readFileSync(absolutePath);
      const contentBytes = fileBuffer.toString('base64');
      const filename = basename(absolutePath);
      message.attachments = [buildAttachment(filename, contentBytes)];
    }

    await sendMail(message);

    drafts.delete(draft_id);
    sessionEmailCount += 1;

    return {
      content: [
        {
          type: 'text',
          text: [
            'Email sent successfully.',
            `To:      ${draft.to.join(', ')}`,
            `Subject: ${draft.subject}`,
            draft.attachmentPath
              ? `Attachment: ${basename(draft.attachmentPath)}`
              : '',
            `Session emails sent: ${sessionEmailCount}/${SESSION_EMAIL_LIMIT}`,
          ]
            .filter(Boolean)
            .join('\n'),
        },
      ],
    };
  }

  throw new Error(`Unknown tool: "${name}"`);
});

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  process.stderr.write('Outlook MCP server running on stdio\n');
}

main().catch((err: unknown) => {
  process.stderr.write(`Fatal: ${String(err)}\n`);
  process.exit(1);
});
