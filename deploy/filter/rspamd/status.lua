-- Nuntius, filter role: numbers for `nuntius status` on control (pklnx/nuntius#165). spam.lua loads
-- this file. Once a minute the worker that checks the mails writes status.json into a volume that
-- only the agent of this server reads (docs/development/agent.md, "Mail status"):
--
--   version       1
--   time          when it was written; all times are seconds of this host's clock
--   spam, normal  how many mails of each kind are learned now
--   valkey_down   since when filter-valkey does not answer, or 0
--   lists         each block list that is on: name, and state: ok, refused or silent (lists.lua)
--
-- No mail depends on it. If the file cannot be written, the log says so once.
local log = require 'rspamd_logger'
local util = require 'rspamd_util'
local lua_redis = require 'lua_redis'

local cfg = rspamd_config:get_all_opt('nuntius')
local redis = lua_redis.parse_redis_server('nuntius')

return function(states)
  local known = { spam = 0, normal = 0, down = 0 } -- the last numbers stay while Valkey is away
  local complained = false

  local function write()
    local list = {}
    for i, s in ipairs(states()) do list[i] = string.format('{"name":"%s","state":"%s"}', s.name, s.state) end
    local text = string.format('{"version":1,"time":%d,"spam":%d,"normal":%d,"valkey_down":%d,"lists":[%s]}\n',
      util.get_time(), known.spam, known.normal, known.down, table.concat(list, ','))
    -- Whole in one step: the agent never reads half of it.
    local file, err = io.open(cfg.status .. '/status.new', 'w')
    local ok = file and file:write(text)
    if file then ok = file:close() and ok end
    if ok then ok, err = os.rename(cfg.status .. '/status.new', cfg.status .. '/status.json') end
    if not ok and not complained then log.errx(rspamd_config, 'nuntius: no numbers for nuntius status: %s', err) end
    complained = not ok
  end

  rspamd_config:add_on_load(function(_, ev_base, worker)
    if worker:get_name() ~= 'rspamd_proxy' then return end
    local function look()
      local function answer(err, numbers)
        if err or type(numbers) ~= 'table' then
          if known.down == 0 then known.down = math.floor(util.get_time()) end
        else
          known = { spam = tonumber(numbers[1]) or 0, normal = tonumber(numbers[2]) or 0, down = 0 }
        end
        write()
      end
      if not lua_redis.redis_make_request_taskless(ev_base, rspamd_config, redis, nil, false, answer, 'HMGET', { 'RS', 'learns_spam', 'learns_ham' }) then
        answer('no connection')
      end
      return true
    end
    rspamd_config:add_periodic(ev_base, cfg.status_every, look, false)
    look()
  end)
end
