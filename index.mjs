import { createSignetInstance } from './src/signet.mjs';

export function createSignet({ dbPath, mode }) {
  const { handle, getUser } = createSignetInstance({ dbPath, mode });
  return { handle, getUser };
}
