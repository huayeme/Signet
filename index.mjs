import { createAuthInstance } from './auth.mjs';

export function createAuth({ dbPath }) {
  const { handle, getUser } = createAuthInstance({ dbPath });
  return { handle, getUser };
}
