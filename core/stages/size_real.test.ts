import { describe, it } from 'vitest';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

const ALL = ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals','numbersToExpressions','antiTamper','addVararg','wrapInFunction'];

const SCRIPTS = {
  small: `print("hello")`,
  medium: `
local M = {}
function M.greet(name) return "Hello, " .. name end
function M.bye(name) return "Bye, " .. name end
print(M.greet("World"))
print(M.bye("World"))
`,
  realistic: `
local Player = {}
Player.__index = Player
function Player.new(name, hp)
  return setmetatable({ name = name, hp = hp, inv = {} }, Player)
end
function Player:takeDmg(n) self.hp = self.hp - n end
function Player:addItem(it) self.inv[#self.inv+1] = it end
function Player:status()
  return self.name .. " HP=" .. self.hp .. " items=" .. #self.inv
end
local p = Player.new("Hero", 100)
p:takeDmg(15)
p:addItem("sword")
p:addItem("potion")
print(p:status())
`,
};

describe('real size', () => {
  for (const [name, src] of Object.entries(SCRIPTS)) {
    it(name, async () => {
      const opts = defaultLuarisOptions();
      for (const f of ALL) (opts as any)[f].enabled = true;
      const inputBytes = Buffer.byteLength(src, 'utf8');
      const sizes: number[] = [];
      for (const seedN of [1n, 7n, 42n, 100n]) {
        const r = await obfuscate({ source: src, target: 'LuaU', options: opts, keyId: 'k', buildId: 'b', seed: seedN, enableChecksum: false });
        sizes.push(Buffer.byteLength(r.output, 'utf8'));
      }
      const avg = sizes.reduce((a,b)=>a+b,0) / sizes.length;
      console.log(`[${name}] in=${inputBytes}b avg_out=${Math.round(avg)}b ratio=${(avg/inputBytes).toFixed(1)}x  samples=${sizes.join(',')}`);
    }, 60000);
  }
});
