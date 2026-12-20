// File names are hints. The selected Lua parser still validates every source.
export const LUA_SOURCE_ACCEPT = '.lua,.luau,.txt,.tl,.ravi,.pluto,.glua';
export function isLuaSourceFile(path: string): boolean {
  return /\.(?:lua|luau|txt|tl|ravi|pluto|glua)$/i.test(path);
}

// API callers may supply a display name or module identifier without an extension.
export function isLuaSourceName(path: string): boolean {
  const leaf = path.split(/[\\/]/).at(-1) ?? '';
  return Boolean(leaf) && (!leaf.includes('.') || isLuaSourceFile(leaf));
}
