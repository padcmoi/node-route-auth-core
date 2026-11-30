/** A value docker-compose.yml sets: the POC has no default of its own. */
export function requiredEnv(name: string) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}
