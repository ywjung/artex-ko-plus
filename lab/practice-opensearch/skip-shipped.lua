-- 이미 보낸 로그를 다시 읽었을 때 버린다.
--
-- 수집기는 파일을 파일 번호(inode)로 알아본다. Docker Desktop 이 다시 켜지면 붙여 둔 폴더의 파일 번호가 바뀌어
-- 같은 파일을 새 파일로 보고 처음부터 다시 읽는다. 문서 _id 는 인덱스 하나 안에서만 중복을 막으므로, 그사이
-- 쓰기 인덱스가 바뀌었으면 지난 로그가 한 벌 더 쌓인다. 그래서 어느 시각까지 보냈는지를 종류(감사·경보)마다
-- 따로 적어 두고, 다시 시작할 때 그 시각까지의 로그를 버린다.
--
-- 로그를 잃는 것보다 겹치는 편이 낫다.
--   * 견주는 시각은 시작할 때 읽은 값으로 고정한다. 도는 동안 들어온 로그는 시각이 앞서도 버리지 않는다.
--   * 읽고 나서 5초 넘게 지난 로그의 시각만 적는다. 버퍼에 담기기 전에 꺼져도 그 로그는 다시 읽는다.
--   * 적힌 시각이 지금보다 앞서 있으면(시계가 틀렸던 때) 쓰지 않는다.
--
-- 다른 웹 서버의 접속 로그는 시각의 모양이 제각각이라 파일마다 어디까지(바이트 위치) 보냈는지로 견준다.
-- 로그가 새 파일로 넘어가면 위치도 처음부터 다시 시작하므로 첫 줄의 지문을 함께 적는다. 지문이 다르면
-- 이름이 같아도 다른 파일이라 아무것도 버리지 않는다.

local STATE = "/state/shipped.txt"
-- 감사 프록시의 timestamp(UTC, 밀리초, 끝에 Z). 길이가 같아 글자 순서가 곧 시각 순서다.
local TIME = "%d%d%d%d%-%d%d%-%d%dT%d%d:%d%d:%d%d%.%d%d%dZ"
local PLACE = "%d%d%d%d%d%d%d%d%d%d:%d%d%d%d%d%d%d%d%d%d%d%d%d%d%d" -- 지문 10자리:위치 15자리

local function copy(from)
  local to = {}
  for kind, at in pairs(from) do to[kind] = at end
  return to
end

local function load_state()
  local shipped = {}
  local file = io.open(STATE, "r")
  if not file then return shipped end
  local now = os.date("!%Y-%m-%dT%H:%M:%S.999Z")
  for line in file:lines() do
    local kind, at = line:match("^(%S+) (" .. TIME .. ")$")
    if kind and at <= now then shipped[kind] = at end
    local file_key, place = line:match("^(web:%S+) (" .. PLACE .. ")$")
    if file_key then shipped[file_key] = place end
  end
  file:close()
  return shipped
end

local boundary = load_state()  -- 시작할 때까지 보낸 시각
local seen = copy(boundary)    -- 지금까지 읽은 시각
local settled = copy(boundary) -- 지난번 tick 때까지 읽은 시각
local dirty = false

local function save_state()
  if dirty then
    local file, why = io.open(STATE .. ".new", "w")
    if not file then
      print("[skip-shipped] 보낸 시각을 적지 못했습니다: " .. tostring(why))
      return
    end
    for kind, at in pairs(settled) do file:write(kind, " ", at, "\n") end
    file:close()
    os.rename(STATE .. ".new", STATE)
    dirty = false
  end
  for kind, at in pairs(seen) do
    if settled[kind] ~= at then
      settled[kind] = at
      dirty = true
    end
  end
end

local heads = {} -- 웹 로그 파일마다 첫 줄의 지문
for key, place in pairs(boundary) do
  if key:sub(1, 4) == "web:" then heads[key] = place:sub(1, 10) end
end

local function fingerprint(line)
  local sum = 5381
  for i = 1, math.min(#line, 4096) do sum = (sum * 33 + line:byte(i)) % 4294967296 end
  return string.format("%010.0f", sum)
end

local function skip_web(record)
  local file, offset, line = record["log_file"], record["log_offset"], record["log"]
  if type(file) ~= "string" or type(offset) ~= "number" or type(line) ~= "string" then return 0, 0, 0 end
  local key = "web:" .. file:gsub("%s", "_")
  if offset == 0 then heads[key] = fingerprint(line) end
  if not heads[key] then return 0, 0, 0 end
  local place = heads[key] .. ":" .. string.format("%015.0f", offset)
  local function same_file(other) return other and other:sub(1, 10) == heads[key] end
  if same_file(boundary[key]) and place <= boundary[key] then return -1, 0, 0 end
  if not same_file(seen[key]) or place > seen[key] then seen[key] = place end
  return 0, 0, 0
end

function skip_shipped(tag, _, record)
  if tag == "tick" then
    save_state()
    return -1, 0, 0
  end
  if tag == "web.access" then return skip_web(record) end
  local kind, at = record["event_kind"], record["timestamp"]
  if type(kind) ~= "string" or not kind:match("^%S+$") or type(at) ~= "string" or not at:match("^" .. TIME .. "$") then
    return 0, 0, 0
  end
  if boundary[kind] and at <= boundary[kind] then return -1, 0, 0 end
  if not seen[kind] or at > seen[kind] then seen[kind] = at end
  return 0, 0, 0
end
