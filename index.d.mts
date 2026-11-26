import type { IncomingMessage, ServerResponse } from 'node:http';

export interface User {
  id: number;
  username: string;
  createdAt: number;
}

export function createSignet(options: { dbPath: string }): {
  handle(req: IncomingMessage, res: ServerResponse): Promise<boolean>;
  getUser(req: IncomingMessage): User | null;
};
