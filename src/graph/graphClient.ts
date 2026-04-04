import { getValidTokens } from '../auth/tokenManager';
import { config } from '../config';

// =============================================================================
// Graph API error shapes
// =============================================================================

/**
 * The innerError block Microsoft attaches to most error responses.
 * Contains the server-side request-id which is essential for filing
 * support tickets or correlating with Azure logs.
 *
 * Documented at:
 * https://learn.microsoft.com/en-us/graph/errors
 */
interface GraphInnerError {
  /** ISO-8601 timestamp of when the error occurred on the server. */
  date?: string;
  /** Server-assigned request correlation ID. Include this in bug reports. */
  'request-id'?: string;
  /** Client-assigned request correlation ID (echoed back by the server). */
  'client-request-id'?: string;
  /**
   * A more specific error code nested inside the top-level code.
   * Example: top-level "generalException" → innerError code "invalidRange".
   */
  code?: string;
}

/**
 * The `error` object inside a Graph API error response.
 *
 * Example response body:
 * {
 *   "error": {
 *     "code": "ErrorMimeContentInvalidBase64String",
 *     "message": "The MIME content has an invalid Base64 string.",
 *     "innerError": { "request-id": "...", "date": "..." }
 *   }
 * }
 */
interface GraphErrorBody {
  /** Machine-readable error code (e.g. "MailboxNotEnabledForRESTAPI"). */
  code: string;
  /** Human-readable description of the error. */
  message: string;
  /** Optional nested error with more specific detail. */
  innerError?: GraphInnerError;
}

/**
 * Top-level shape of a Graph API error response body.
 * The outer `error` wrapper is always present on failure.
 */
interface GraphErrorResponse {
  error: GraphErrorBody;
}

// =============================================================================
// Graph API request shapes
// =============================================================================

/**
 * A single email recipient as expected by the Graph API.
 * `name` is optional but improves how the address renders in mail clients.
 */
export interface Recipient {
  emailAddress: {
    address: string;
    name?: string;
  };
}

/**
 * The body of an email message.
 * Use 'Text' for plain-text bodies and 'HTML' when the content field
 * contains HTML markup.
 */
export interface MessageBody {
  contentType: 'Text' | 'HTML';
  content: string;
}

/**
 * A file attachment encoded as a base64 string.
 *
 * Graph supports three attachment types (@odata.type discriminator):
 *   - #microsoft.graph.fileAttachment   — raw file bytes (this interface)
 *   - #microsoft.graph.itemAttachment   — attached Outlook item (email, event)
 *   - #microsoft.graph.referenceAttachment — OneDrive link
 *
 * `isInline` + `contentId` together support inline images in HTML bodies:
 *   set isInline=true, contentId="logo", and reference it as <img src="cid:logo">
 *   in the HTML body content.
 */
export interface FileAttachment {
  /** Fixed discriminator value — tells Graph this is a raw file attachment. */
  '@odata.type': '#microsoft.graph.fileAttachment';
  /** Filename that appears in the recipient's mail client. */
  name: string;
  /** Base64-encoded file content. Graph enforces a 3 MB limit per attachment. */
  contentBytes: string;
  /** MIME type, e.g. "application/pdf" or "image/png". */
  contentType: string;
  /**
   * When true, the attachment is embedded in the message body rather than
   * listed separately in the attachments pane. Requires a matching contentId
   * referenced as `cid:<contentId>` in an HTML body.
   */
  isInline?: boolean;
  /**
   * Content-ID for inline embedding. Only meaningful when isInline is true.
   * Must match the `cid:` reference in the HTML body exactly.
   */
  contentId?: string;
}

/** Email importance level. Renders as a priority flag in most mail clients. */
export type Importance = 'low' | 'normal' | 'high';

/**
 * A complete Graph API message object.
 *
 * Only `subject`, `body`, and `toRecipients` are required. All other fields
 * default to sensible values on the server side if omitted.
 */
export interface GraphMessage {
  subject: string;
  body: MessageBody;
  toRecipients: Recipient[];
  ccRecipients?: Recipient[];
  bccRecipients?: Recipient[];
  /** Reply-to addresses — overrides the sender address for replies. */
  replyTo?: Recipient[];
  attachments?: FileAttachment[];
  importance?: Importance;
}

/**
 * Payload for POST /me/sendMail.
 *
 * `saveToSentItems` controls whether Graph writes a copy to the
 * Sent Items folder. Defaults to true on the server, but we set it
 * explicitly so the behavior is never ambiguous.
 */
export interface SendMailRequest {
  message: GraphMessage;
  saveToSentItems: boolean;
}

// =============================================================================
// Custom error class
// =============================================================================

/**
 * Thrown by sendMail when the Graph API returns a non-2xx response.
 *
 * Carries structured fields so callers can inspect the failure without
 * parsing the message string:
 *
 *   try { await sendMail(msg); }
 *   catch (err) {
 *     if (err instanceof GraphClientError && err.statusCode === 429) {
 *       // handle throttling
 *     }
 *   }
 */
export class GraphClientError extends Error {
  /** HTTP status code returned by the Graph API (e.g. 400, 401, 403, 429). */
  readonly statusCode: number;
  /**
   * Machine-readable error code from Graph's error.code field
   * (e.g. "ErrorInvalidRecipients", "MailboxNotEnabledForRESTAPI").
   * Set to "UnknownError" when the response body was not valid JSON.
   */
  readonly graphCode: string;
  /**
   * Server-assigned request correlation ID from innerError.
   * Include this when filing support issues or searching Azure logs.
   */
  readonly requestId: string | undefined;
  /**
   * Seconds to wait before the next attempt, parsed from the Retry-After
   * response header. Only present on 429 responses where Graph provides the
   * header. Callers can use this to schedule a retry without guessing.
   */
  readonly retryAfterSeconds: number | undefined;

  constructor(
    message: string,
    graphCode: string,
    statusCode: number,
    requestId?: string,
    retryAfterSeconds?: number
  ) {
    super(message);
    this.name = 'GraphClientError';
    this.graphCode = graphCode;
    this.statusCode = statusCode;
    this.requestId = requestId;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

// =============================================================================
// Error parsing
// =============================================================================

/**
 * Reads the response body and returns a GraphClientError with as much
 * structured detail as the body contains.
 *
 * Strategy:
 *   1. Read body as text (works even if Graph returns an empty body).
 *   2. Try to parse as JSON and extract error.code, error.message,
 *      and innerError['request-id'].
 *   3. Fall back to the raw text if JSON parsing fails (e.g. 502 from a
 *      reverse proxy that returns HTML).
 *
 * We never let JSON.parse throw out of this function — a malformed body
 * is a valid failure mode and the caller should still get a clean error.
 */
async function parseGraphError(response: Response): Promise<GraphClientError> {
  const statusCode = response.status;

  // Read Retry-After before consuming the body. The header value is a decimal
  // integer number of seconds when Graph sets it (not an HTTP-date). We reject
  // anything that isn't a plain integer string to avoid NaN propagating.
  const retryAfterRaw = response.headers.get('Retry-After');
  const retryAfterSeconds =
    retryAfterRaw !== null && /^\d+$/.test(retryAfterRaw.trim())
      ? parseInt(retryAfterRaw.trim(), 10)
      : undefined;

  let rawText = '';

  try {
    rawText = await response.text();
  } catch {
    // Body read failed — produce a minimal error with just the status.
    return new GraphClientError(
      `HTTP ${statusCode} (response body could not be read)`,
      'UnknownError',
      statusCode,
      undefined,
      retryAfterSeconds
    );
  }

  // Attempt structured JSON parse.
  try {
    const json = JSON.parse(rawText) as Partial<GraphErrorResponse>;
    const errorBody = json.error;

    if (errorBody && typeof errorBody.message === 'string') {
      const requestId = errorBody.innerError?.['request-id'];
      const hint = buildHint(statusCode, errorBody.code, retryAfterSeconds);

      const fullMessage = [
        `Graph API error [${errorBody.code ?? 'UnknownCode'}] (HTTP ${statusCode}): ${errorBody.message}`,
        hint,
        requestId ? `Request-ID: ${requestId}` : undefined,
      ]
        .filter(Boolean)
        .join('\n');

      return new GraphClientError(
        fullMessage,
        errorBody.code ?? 'UnknownCode',
        statusCode,
        requestId,
        retryAfterSeconds
      );
    }
  } catch {
    // Not JSON — fall through to raw text path.
  }

  // Fallback: raw text (HTML error from a proxy, plain-text 5xx, etc.)
  return new GraphClientError(
    `Graph API error (HTTP ${statusCode}): ${rawText || '(empty body)'}`,
    'UnknownError',
    statusCode,
    undefined,
    retryAfterSeconds
  );
}

/**
 * Returns an actionable hint string for common Graph error status codes,
 * or undefined when no canned hint applies.
 *
 * @param retryAfterSeconds - Parsed from the Retry-After response header;
 *   only relevant for 429 responses. Undefined when the header was absent.
 */
function buildHint(
  statusCode: number,
  graphCode: string | undefined,
  retryAfterSeconds: number | undefined
): string | undefined {
  if (statusCode === 401) {
    return 'Hint: Access token is invalid or expired. Run: npm run login';
  }
  if (statusCode === 403) {
    return 'Hint: Insufficient permissions. Verify Mail.Send is granted in your Azure app registration.';
  }
  if (statusCode === 429) {
    // Surface the exact wait time when Graph provides it — far more useful
    // than a generic "wait a moment" that gives no guidance on duration.
    return retryAfterSeconds !== undefined
      ? `Hint: Request throttled by Microsoft Graph. Retry after ${retryAfterSeconds} second${retryAfterSeconds === 1 ? '' : 's'}.`
      : 'Hint: Request throttled by Microsoft Graph. Wait a moment before retrying.';
  }
  if (statusCode === 400 && graphCode === 'MailboxNotEnabledForRESTAPI') {
    return 'Hint: The UNC mailbox is not enabled for Graph API access. Contact UNC IT.';
  }
  if (statusCode === 400 && graphCode === 'ErrorInvalidRecipients') {
    return 'Hint: One or more recipient addresses are invalid or do not exist.';
  }
  return undefined;
}

// =============================================================================
// Core API call
// =============================================================================

/**
 * Sends an email via POST /me/sendMail on the Microsoft Graph API.
 *
 * Retrieves a valid access token from the token manager (refreshing silently
 * if needed) and submits the full message payload as JSON.
 *
 * On success, Graph returns 202 Accepted with an empty body.
 * On failure, throws GraphClientError with a human-readable message,
 * a machine-readable graphCode, the HTTP status, and the server request-id.
 *
 * Attachment size limit: Graph enforces a 3 MB ceiling per FileAttachment
 * (contentBytes is base64 so the raw file must be ≤ ~2.2 MB).
 * For larger files use the upload session API instead.
 */
export async function sendMail(message: GraphMessage): Promise<void> {
  const tokens = await getValidTokens();

  const payload: SendMailRequest = {
    message,
    saveToSentItems: true,
  };

  let response: Response;
  try {
    response = await fetch(`${config.graphBaseUrl}/me/sendMail`, {
      method: 'POST',
      headers: {
        Authorization: `${tokens.tokenType} ${tokens.accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
  } catch (networkErr) {
    throw new Error(
      `Network error contacting Graph API: ${String(networkErr)}. ` +
        'Check your internet connection.'
    );
  }

  if (!response.ok) {
    throw await parseGraphError(response);
  }
  // 202 Accepted — Graph sends no response body on success.
}

// =============================================================================
// Builder helpers (used by server.ts to assemble message payloads)
// =============================================================================

/**
 * Converts a list of plain email address strings into Graph Recipient objects.
 * Trims whitespace from each address before wrapping.
 */
export function buildRecipients(addresses: string[]): Recipient[] {
  return addresses.map((address) => ({
    emailAddress: { address: address.trim() },
  }));
}

/**
 * Constructs a FileAttachment object ready to embed in a GraphMessage.
 *
 * @param filename     - Display name shown in the recipient's mail client.
 * @param contentBytes - Base64-encoded file content (use Buffer.toString('base64')).
 * @param contentType  - MIME type; defaults to application/octet-stream.
 * @param isInline     - Set true for inline images referenced via cid: in HTML.
 * @param contentId    - The cid: identifier for inline images.
 */
export function buildAttachment(
  filename: string,
  contentBytes: string,
  contentType = 'application/octet-stream',
  isInline?: boolean,
  contentId?: string
): FileAttachment {
  const attachment: FileAttachment = {
    '@odata.type': '#microsoft.graph.fileAttachment',
    name: filename,
    contentBytes,
    contentType,
  };
  if (isInline !== undefined) attachment.isInline = isInline;
  if (contentId !== undefined) attachment.contentId = contentId;
  return attachment;
}
