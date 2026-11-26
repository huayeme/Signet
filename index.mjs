import { createSignetInstance } from './src/signet.mjs';

export function createSignet({ dbPath }) {
  const { handle, getUser } = createSignetInstance({ dbPath });
  return { handle, getUser };
}
