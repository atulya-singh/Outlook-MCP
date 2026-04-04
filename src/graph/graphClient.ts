import { getValidTokens } from '../auth/tokenManager';
import { config } from '../config';

export interface Recipient {
  emailAddress: { address: string; name?: string };
}

export interface FileAttachment {
  '@odata.type': '#microsoft.graph.fileAttachment';
  name: string;
  contentBytes: string;
  contentType: string;
}

export interface MessageBody {
  contentType: 'Text' | 'HTML';
  content: string;
}

export interface GraphMessage {
  subject: string;
  body: MessageBody;
  toRecipients: Recipient[];
  attachments?: FileAttachment[];
}

export interface SendMailRequest {
  message: GraphMessage;
  saveToSentItems: boolean;
}

export async function sendMail(message: GraphMessage): Promise<void> {
  const tokens = await getValidTokens();

  const payload: SendMailRequest = {
    message,
    saveToSentItems: true,
  };

  const response = await fetch(`${config.graphBaseUrl}/me/sendMail`, {
    method: 'POST',
    headers: {
      Authorization: `${tokens.tokenType} ${tokens.accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const body = await response.text();
    throw new Error(`Graph API error (${response.status}): ${body}`);
  }
}

export function buildRecipients(addresses: string[]): Recipient[] {
  return addresses.map((address) => ({
    emailAddress: { address: address.trim() },
  }));
}

export function buildAttachment(
  filename: string,
  contentBytes: string,
  contentType = 'application/octet-stream'
): FileAttachment {
  return {
    '@odata.type': '#microsoft.graph.fileAttachment',
    name: filename,
    contentBytes,
    contentType,
  };
}
