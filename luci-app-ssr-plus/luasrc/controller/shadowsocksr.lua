-- Copyright (C) 2017 yushi studio <ywb94@qq.com>
-- Licensed to the public under the GNU General Public License v3.
module("luci.controller.shadowsocksr", package.seeall)
require "nixio"
require "nixio.fs"
require "luci.util"
require "luci.template"
require "luci.sys"
local i18n = require "luci.i18n"
local datatypes = require "luci.cbi.datatypes"
local json = require "luci.jsonc"
local xml = require "luci.xml"
local translate = i18n.translate

local function fresh_uci()
	return require("luci.model.uci").cursor()
end

-- ============================================================
-- 常量
-- ============================================================
local CLASH_API_PORT = "16756"
local COMPONENT_HELPER = "/usr/share/shadowsocksr/update_components.sh"
local SERVER_DETECT_CACHE = "/tmp/ssrplus_server_detect.json"
local SERVER_DETECT_LOCK = "/tmp/ssrplus_server_detect.lock"
local SUBSCRIBE_LOCK_FILE = "/var/lock/ssrplus_subscribe.lock"
local SUBSCRIBE_STATUS_FILE = "/tmp/ssrplus_subscribe.status"
local SUBSCRIBE_PID_FILE = "/var/run/ssrplus_subscribe.pid"
local CLASH_RULES_DIR = "/etc/ssrplus/clash"
local SUPPORTED_COMPONENTS = {
	mainprogram = true,
	xray = true,
	mihomo = true,
	naiveproxy = true
}
local SUPPORTED_GEO_COMPONENTS = {
	{ name = "country_mmdb", require = nil },
	{ name = "geosite", require = "/etc/openclash" },
	{ name = "v2ray_geoip", require = nil },
	{ name = "v2ray_geosite", require = nil }
}

-- ============================================================
-- 通用工具函数
-- ============================================================
local function trim(value)
	return tostring(value or ""):gsub("^%s+", ""):gsub("%s+$", "")
end

local function sanitize_single_line(value)
	return trim(tostring(value or ""):gsub("[\r\n]+", " "))
end

local function isdirectory(dirname)
	return nixio.fs.stat(dirname, "type") == "dir"
end

local function parse_nonnegative_int(value)
	local number = tonumber(value)
	if not number then
		return nil
	end
	number = math.floor(number)
	if number < 0 then
		return nil
	end
	return number
end

local function sanitize_mac(value)
	value = trim(value):upper():gsub("-", ":")
	if value:match("^%x%x:%x%x:%x%x:%x%x:%x%x:%x%x$") then
		return value
	end
	return ""
end

local function normalize_client_ip(value)
	value = trim(value)
	if value == "" then
		return ""
	end
	if datatypes.cidr4(value) or datatypes.ip4addr(value) then
		return value
	end
	return ""
end

local function urlencode(str)
	if not str then return "" end
	return tostring(str):gsub("[^%w%-_%.~]", function(c)
		return string.format("%%%02X", string.byte(c))
	end)
end

local function is_ipv6_address(addr)
	addr = tostring(addr or "")
	return addr ~= "" and addr:find(":", 1, true) ~= nil
end

local function is_fake_ip(addr, family)
	addr = tostring(addr or ""):lower()
	if addr == "" then
		return false
	end
	if family == "inet6" or is_ipv6_address(addr) then
		return addr:match("^2001:0*2::") ~= nil
			or addr:match("^2001:0*2:0+:0+:") ~= nil
	end
	local o1, o2 = addr:match("^(%d+)%.(%d+)%.")
	o1 = tonumber(o1)
	o2 = tonumber(o2)
	return o1 == 198 and (o2 == 18 or o2 == 19)
end

local function parse_ipv4_u32(ip)
	local a, b, c, d = tostring(ip or ""):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
	if not a or not b or not c or not d then
		return nil
	end
	if a > 255 or b > 255 or c > 255 or d > 255 then
		return nil
	end
	return ((a * 256 + b) * 256 + c) * 256 + d
end

local function parse_whitelist_intervals(text)
	local intervals = {}
	local body = tostring(text or "")
	for a, b in body:gmatch("(%d+%.%d+%.%d+%.%d+)%s*%-%s*(%d+%.%d+%.%d+%.%d+)") do
		local s = parse_ipv4_u32(a)
		local e = parse_ipv4_u32(b)
		if s and e then
			if s > e then s, e = e, s end
			intervals[#intervals + 1] = { s, e }
		end
	end
	for ip, prefix in body:gmatch("(%d+%.%d+%.%d+%.%d+)/(%d+)") do
		local base = parse_ipv4_u32(ip)
		local p = tonumber(prefix)
		if base and p and p >= 0 and p <= 32 then
			local host_count = (p == 0) and 4294967296 or (2 ^ (32 - p))
			local net_start = math.floor(base / host_count) * host_count
			intervals[#intervals + 1] = { net_start, net_start + host_count - 1 }
		end
	end
	for ip in body:gmatch("(%d+%.%d+%.%d+%.%d+)") do
		local v = parse_ipv4_u32(ip)
		if v then
			intervals[#intervals + 1] = { v, v }
		end
	end
	return intervals
end

local function is_ip_in_intervals(ip, intervals)
	local v = parse_ipv4_u32(ip)
	if not v then
		return false
	end
	for _, range in ipairs(intervals or {}) do
		if v >= range[1] and v <= range[2] then
			return true
		end
	end
	return false
end

local function is_valid_sid(sid)
	return type(sid) == "string" and sid:match("^[%w_]+$") ~= nil
end

local function is_valid_host(host)
	host = trim(host)
	if host == "" or host:find("[%s'\"`$;|&<>\\]") then
		return false
	end
	return datatypes.host(host) or datatypes.ipaddr(host) or host:match("^[%w%.%-%:]+$") ~= nil
end

-- ============================================================
-- CSV 处理（Clash 客户端规则）
-- ============================================================
local function get_clash_client_rule_csv_path(sid)
	sid = trim(sid)
	if not is_valid_sid(sid) then
		return nil
	end
	return string.format("%s/%s.csv", CLASH_RULES_DIR, sid)
end

local function csv_escape(value)
	value = tostring(value or ""):gsub("[\r\n]+", " ")
	if value:find('[",]') then
		return '"' .. value:gsub('"', '""') .. '"'
	end
	return value
end

local function parse_csv_line(line)
	local cols = {}
	local cur = ""
	local in_quote = false
	local i = 1

	while i <= #line do
		local ch = line:sub(i, i)
		if ch == '"' then
			if in_quote and line:sub(i + 1, i + 1) == '"' then
				cur = cur .. '"'
				i = i + 1
			else
				in_quote = not in_quote
			end
		elseif ch == "," and not in_quote then
			cols[#cols + 1] = cur
			cur = ""
		else
			cur = cur .. ch
		end
		i = i + 1
	end

	cols[#cols + 1] = cur
	return cols
end

local function read_clash_client_rules_csv(sid)
	local rules = {}
	local csv_path = get_clash_client_rule_csv_path(sid)
	if not csv_path or not nixio.fs.access(csv_path) then
		return rules
	end

	local raw = nixio.fs.readfile(csv_path)
	if not raw or raw == "" then
		return rules
	end

	local first = true
	for line in tostring(raw):gsub("\r", ""):gmatch("[^\n]+") do
		local text = trim(line)
		if text ~= "" then
			local is_header = first and text:lower() == "enabled,client,policy,remarks,client_mac"
			first = false
			if not is_header then
				local cols = parse_csv_line(line)
				if #cols >= 4 then
					rules[#rules + 1] = {
						id = tostring(#rules + 1),
						enabled = cols[1] == "1" or tostring(cols[1] or ""):lower() == "true",
						ip_addr = trim(cols[2] or ""),
						policy_group = trim(cols[3] or ""),
						remarks = trim(cols[4] or ""),
						client_mac = sanitize_mac(cols[5] or "")
					}
				end
			end
		end
	end

	return rules
end

local function write_clash_client_rules_csv(sid, rows)
	local csv_path = get_clash_client_rule_csv_path(sid)
	if not csv_path then
		return false
	end

	nixio.fs.mkdirr(CLASH_RULES_DIR)
	local lines = { "enabled,client,policy,remarks,client_mac" }
	for _, row in ipairs(rows or {}) do
		lines[#lines + 1] = table.concat({
			row.enabled == "1" and "1" or "0",
			csv_escape(row.ip_addr or ""),
			csv_escape(row.policy_group or ""),
			csv_escape(row.remarks or ""),
			csv_escape(row.client_mac or "")
		}, ",")
	end

	return nixio.fs.writefile(csv_path, table.concat(lines, "\n") .. "\n")
end

local function read_clash_client_rules(sid)
	return read_clash_client_rules_csv(sid)
end

-- ============================================================
-- LAN 客户端收集
-- ============================================================
local function collect_lan_clients()
	local clients = {}
	local seen = {}

	luci.sys.net.host_hints(function(mac, ipv4, _, name)
		local ip = trim(ipv4)
		local norm_mac = sanitize_mac(mac)
		if ip ~= "" and not seen[ip] then
			seen[ip] = true
			clients[#clients + 1] = {
				ip = ip,
				mac = norm_mac,
				name = trim(name) ~= "" and trim(name) or ip
			}
		end
	end)

	table.sort(clients, function(a, b)
		return tostring(a.name or a.ip) < tostring(b.name or b.ip)
	end)

	return clients
end

-- ============================================================
-- 延迟探测
-- ============================================================
local function normalize_ping_ms(value, scale)
	local num = tonumber(value)
	if not num or num <= 0 then
		return nil
	end
	local scaled = scale and (num * scale) or num
	if scaled > 0 and scaled < 1 then
		return 1
	end
	return math.floor(scaled + 0.5)
end

-- ============================================================
-- Clash 相关
-- ============================================================
local function get_clash_secret(sid)
	local c = fresh_uci()
	local secret = trim(c:get_first("shadowsocksr", "global", "clash_api_secret") or "")
	if secret == "" then
		secret = "clash"
	end
	return secret
end

local function get_clash_cache_file(sid)
	sid = trim(sid)
	if not is_valid_sid(sid) then return nil end
	return "/etc/ssrplus/clash/" .. sid .. ".yaml"
end

local function get_clash_state_file(sid)
	sid = trim(sid)
	if not is_valid_sid(sid) then return nil end
	return "/etc/ssrplus/clash/" .. sid .. ".cache.db"
end

local function clash_process_running()
	return luci.sys.call(
		"(busybox ps -w 2>/dev/null || busybox ps) | grep -E '(^|[[:space:]/])ssr-retcp([[:space:]]|$)' >/dev/null 2>&1"
	) == 0
end

local function global_client_running()
	local c = fresh_uci()
	local process_list = luci.sys.exec("busybox ps -w 2>/dev/null || busybox ps")
	local global_server = c:get_first("shadowsocksr", "global", "global_server", "nil")
	local global_type = global_server ~= "nil" and (c:get("shadowsocksr", global_server, "type") or "") or ""

	if process_list:find("tcp.only.ssr.retcp")
		or process_list:find("tcp.udp.ssr.retcp")
		or process_list:find("local.ssr.retcp")
		or process_list:find("local.udp.ssr.retcp") then
		return true
	end

	if (global_type == "clash" or global_type == "v2ray" or global_type == "tuic" or global_type == "ss" or global_type == "ss-rust")
		and process_list:find("ssr%-retcp") then
		return true
	end

	if (global_type == "clash" or global_type == "v2ray" or global_type == "tuic" or global_type == "ss" or global_type == "ss-rust")
		and process_list:find("mihomo")
		and (process_list:find("/clash%-") or process_list:find("/v2ray%-") or process_list:find("/tuic%-") or process_list:find("/ss%-")) then
		return true
	end

	if global_type == "socks5"
		and process_list:find("ipt2socks")
		and (process_list:find("%-T") or process_list:find("%-%-tcp%-only")) then
		return true
	end

	return false
end

local function get_active_node_runtime(sid)
	local c = fresh_uci()
	if not sid or sid == "" or sid == "nil" or c:get("shadowsocksr", sid) ~= "servers" then
		return nil, nil
	end

	local stype = (c:get("shadowsocksr", sid, "type") or ""):lower()
	local proto = (c:get("shadowsocksr", sid, "v2ray_protocol") or ""):lower()
	local backend
	local protocol

	local is_mihomo_running = clash_process_running()

	if stype == "ss" then
		backend = translate("Mihomo")
		protocol = translate("ShadowSocks")
	elseif stype == "clash" then
		backend = translate("Mihomo")
		protocol = translate("Clash")
	elseif stype == "tuic" then
		backend = translate("Mihomo")
		protocol = translate("TUIC")
	elseif stype == "ssr" then
		backend = translate("ShadowsocksR")
	elseif stype == "ss-rust" then
		if is_mihomo_running then
			backend = translate("Mihomo")
			protocol = translate("ShadowSocks-Rust")
		else
			backend = translate("ShadowSocks-Rust")
		end
	elseif stype == "v2ray" then
		local proto_map = {
			vmess = "VMess",
			vless = "VLESS",
			trojan = "Trojan",
			socks = "SOCKS5",
			hysteria2 = "Hysteria2",
			anytls = "AnyTLS",
			shadowsocks = "Shadowsocks",
			http = "HTTP"
		}
		if is_mihomo_running then
			backend = translate("Mihomo")
		else
			backend = translate("Xray")
		end
		if proto_map[proto] then
			protocol = translate(proto_map[proto])
		end
	elseif stype == "trojan" then
		backend = translate("Trojan")
	elseif stype == "naiveproxy" then
		backend = translate("NaiveProxy")
	elseif stype == "socks5" then
		backend = translate("SOCKS5")
	elseif stype == "shadowtls" then
		backend = translate("ShadowTLS")
	elseif stype == "hysteria2" then
		backend = translate("Hysteria2")
	end

	if not backend or backend == "" then
		backend = trim(stype)
	end

	return backend, protocol
end

local function get_running_status_text()
	local c = fresh_uci()
	local sid = c:get_first("shadowsocksr", "global", "global_server", "nil")
	local backend, protocol = get_active_node_runtime(sid)

	if backend and backend ~= "" and protocol and protocol ~= "" and backend ~= protocol then
		return string.format(translate("RUNNING in %s (%s) Mode"), backend, protocol)
	end

	if backend and backend ~= "" then
		return string.format(translate("RUNNING in %s Mode"), backend)
	end

	return translate("RUNNING")
end

local function is_active_clash_node(sid)
	if not sid or sid == "" then return false end
	local c = fresh_uci()
	if c:get("shadowsocksr", sid) ~= "servers" then return false end
	if c:get("shadowsocksr", sid, "type") ~= "clash" then return false end
	if c:get_first("shadowsocksr", "global", "global_server") ~= sid then return false end
	return clash_process_running()
end

local function resolve_active_clash_sid(sid)
	if is_active_clash_node(sid) then
		return sid
	end

	local c = fresh_uci()
	local current_sid = c:get_first("shadowsocksr", "global", "global_server")
	if is_active_clash_node(current_sid) then
		return current_sid
	end

	return nil
end

local function clash_api_request(sid, method, path, body)
	sid = resolve_active_clash_sid(sid)
	if not sid then
		return nil
	end
	local secret = get_clash_secret(sid)
	local url = string.format("http://127.0.0.1:%s%s", CLASH_API_PORT, tostring(path or ""))
	local cmd = string.format(
		"curl -sL -m 5 --retry 1 -w '\n__CURL_STATUS__:%%{http_code}' -H %s -H %s -X %s %s %s",
		luci.util.shellquote("Content-Type: application/json"),
		luci.util.shellquote("Authorization: Bearer " .. secret),
		luci.util.shellquote(method),
		luci.util.shellquote(url),
		body and ("-d " .. luci.util.shellquote(body)) or ""
	)
	local output = luci.sys.exec(cmd)
	if not output or output == "" then
		return nil
	end
	local body_output = output:gsub("\n__CURL_STATUS__:%d%d%d%s*$", "")
	local code = output:match("__CURL_STATUS__:(%d%d%d)")
	return {
		code = tonumber(code),
		body = body_output
	}
end

local function use_fw4_backend()
	return luci.sys.call("command -v fw4 >/dev/null") == 0
end

local function parse_clash_groups(raw)
	local info = json.parse(raw or "")
	local proxies = info and info.proxies or nil
	local groups = {}
	if type(proxies) ~= "table" then
		return groups
	end
	for name, value in pairs(proxies) do
		if type(value) == "table" and type(value.all) == "table" and #value.all > 0 then
			groups[#groups + 1] = {
				name = name,
				type = value.type or "",
				now = value.now or "",
				all = value.all
			}
		end
	end
	table.sort(groups, function(a, b) return tostring(a.name) < tostring(b.name) end)
	return groups
end

local function parse_kv_output(raw)
	local data = {}
	for line in tostring(raw or ""):gmatch("[^\r\n]+") do
		local key, value = line:match("^([%w_]+)=(.*)$")
		if key then
			data[key] = value
		end
	end
	return data
end

local function with_detect_cache_lock(fn)
	for _ = 1, 40 do
		if nixio.fs.mkdir(SERVER_DETECT_LOCK) then
			local ok, ret = pcall(fn)
			nixio.fs.rmdir(SERVER_DETECT_LOCK)
			if ok then
				return ret
			end
			return nil
		end
		local st = nixio.fs.stat(SERVER_DETECT_LOCK)
		if st and st.mtime and (os.time() - st.mtime) > 15 then
			nixio.fs.rmdir(SERVER_DETECT_LOCK)
		else
			nixio.nanosleep(0, 50000000)
		end
	end
	return nil
end

local function load_detect_cache()
	local raw = nixio.fs.readfile(SERVER_DETECT_CACHE)
	if not raw or raw == "" then
		return {}
	end
	local parsed = json.parse(raw)
	return type(parsed) == "table" and parsed or {}
end

local function save_detect_cache_batch(entries)
	if type(entries) ~= "table" or next(entries) == nil then
		return
	end
	with_detect_cache_lock(function()
		local cache = load_detect_cache()
		for sid, data in pairs(entries) do
			if sid and sid ~= "" and type(data) == "table" then
				cache[sid] = data
			end
		end
		nixio.fs.writefile(SERVER_DETECT_CACHE, json.stringify(cache))
	end)
end

-- ============================================================
-- 组件 / Geo 状态读取与写 JSON
-- ============================================================
local function read_component_state(component, action)
	if not SUPPORTED_COMPONENTS[component] then
		return nil, 400, "unsupported_component"
	end

	local mirror = luci.http.formvalue("mirror") or ""
	local cmd = string.format(
		"COMPONENT_MIRROR=%s /bin/sh %s %s 2>/dev/null",
		luci.util.shellquote(mirror),
		luci.util.shellquote(COMPONENT_HELPER),
		luci.util.shellquote(component .. "_" .. action)
	)
	return parse_kv_output(luci.sys.exec(cmd))
end

local function read_geo_state(component, action)
	local is_supported = false
	for _, item in ipairs(SUPPORTED_GEO_COMPONENTS) do
		if item.name == component then
			is_supported = true
			break
		end
	end

	if not is_supported then
		return nil, 400, "unsupported_component"
	end

	local mirror = luci.http.formvalue("mirror") or ""
	local cmd = string.format(
		"COMPONENT_MIRROR=%s /bin/sh %s %s 2>/dev/null",
		luci.util.shellquote(mirror),
		luci.util.shellquote(COMPONENT_HELPER),
		luci.util.shellquote(component .. "_" .. action)
	)
	return parse_kv_output(luci.sys.exec(cmd))
end

local function write_component_json(data)
	luci.http.prepare_content("application/json")
	luci.http.write_json({
		component = data.component or "xray",
		installed = data.installed == "1",
		current_version = data.current_version or "",
		latest_version = data.latest_version or "",
		previous_version = data.previous_version or "",
		arch = data.arch or "",
		asset = data.asset or "",
		package_manager = data.package_manager or "",
		can_upgrade = data.can_upgrade == "1",
		success = data.success == "1",
		error = data.error or "",
		message = data.message or ""
	})
end

local function write_geo_json(data)
	luci.http.prepare_content("application/json")
	luci.http.write_json({
		component = data.component or "country_mmdb",
		installed = data.installed == "1",
		current_version = data.current_version or "",
		current_version_extra = data.current_version_extra or "",
		latest_version = data.latest_version or "",
		can_upgrade = data.can_upgrade == "1",
		success = data.success == "1",
		error = data.error or "",
		message = data.message or ""
	})
end

-- ============================================================
-- 路由注册
-- ============================================================
function index()
	if not nixio.fs.access("/etc/config/shadowsocksr") then
		return
	end
	local page
	page = entry({"admin", "services", "shadowsocksr"}, alias("admin", "services", "shadowsocksr", "client"), _("ShadowSocksR Plus+"), 10)
	page.dependent = true
	page.acl_depends = { "luci-app-ssr-plus" }

	-- 页面
	entry({"admin", "services", "shadowsocksr", "client"}, cbi("shadowsocksr/client"), _("SSR Client"), 10).leaf = true
	entry({"admin", "services", "shadowsocksr", "servers"}, arcombine(cbi("shadowsocksr/servers"), cbi("shadowsocksr/client-config")), _("Servers Nodes"), 20).leaf = true
	entry({"admin", "services", "shadowsocksr", "control"}, cbi("shadowsocksr/control"), _("Access Control"), 30).leaf = true
	entry({"admin", "services", "shadowsocksr", "advanced"}, cbi("shadowsocksr/advanced"), _("Advanced Settings"), 50).leaf = true
	entry({"admin", "services", "shadowsocksr", "server"}, arcombine(cbi("shadowsocksr/server"), cbi("shadowsocksr/server-config")), _("SSR Server"), 60).leaf = true
	entry({"admin", "services", "shadowsocksr", "component"}, form("shadowsocksr/component"), _("Component Update"), 65).leaf = true
	entry({"admin", "services", "shadowsocksr", "status"}, form("shadowsocksr/status"), _("Status"), 70).leaf = true
	entry({"admin", "services", "shadowsocksr", "log"}, form("shadowsocksr/log"), _("Log"), 80).leaf = true

	-- 状态 / 操作
	entry({"admin", "services", "shadowsocksr", "check"}, call("check_status")).leaf = true
	entry({"admin", "services", "shadowsocksr", "refresh"}, call("refresh_data")).leaf = true
	entry({"admin", "services", "shadowsocksr", "subscribe"}, call("subscribe")).leaf = true
	entry({"admin", "services", "shadowsocksr", "subscribe_status"}, call("subscribe_status")).leaf = true
	entry({"admin", "services", "shadowsocksr", "checkport"}, call("check_port")).leaf = true
	entry({"admin", "services", "shadowsocksr", "get_log"}, call("get_log")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clear_log"}, call("clear_log")).leaf = true
	entry({"admin", "services", "shadowsocksr", "run"}, call("act_status")).leaf = true
	entry({"admin", "services", "shadowsocksr", "status_info"}, call("act_status_info")).leaf = true
	entry({"admin", "services", "shadowsocksr", "ping"}, call("act_ping")).leaf = true
	entry({"admin", "services", "shadowsocksr", "ping_batch"}, call("act_ping_batch")).leaf = true
	entry({"admin", "services", "shadowsocksr", "reset"}, call("act_reset")).leaf = true
	entry({"admin", "services", "shadowsocksr", "restart"}, call("act_restart")).leaf = true
	entry({"admin", "services", "shadowsocksr", "delete"}, call("act_delete")).leaf = true
	entry({"admin", "services", "shadowsocksr", "save_order"}, call("save_order")).leaf = true
	entry({"admin", "services", "shadowsocksr", "delete_node"}, call("act_delete_node")).leaf = true

	-- 订阅
	entry({"admin", "services", "shadowsocksr", "add_subscribe_item"}, call("add_subscribe_item")).leaf = true
	entry({"admin", "services", "shadowsocksr", "delete_subscribe_item"}, call("delete_subscribe_item")).leaf = true
	entry({"admin", "services", "shadowsocksr", "toggle_subscribe_item_enabled"}, call("toggle_subscribe_item_enabled")).leaf = true

	-- 组件
	entry({"admin", "services", "shadowsocksr", "component_local_status"}, call("component_local_status")).leaf = true
	entry({"admin", "services", "shadowsocksr", "component_set_mirror"}, call("component_set_mirror")).leaf = true
	entry({"admin", "services", "shadowsocksr", "component_status"}, call("component_status")).leaf = true
	entry({"admin", "services", "shadowsocksr", "component_upgrade"}, call("component_upgrade")).leaf = true

	-- Geo
	entry({"admin", "services", "shadowsocksr", "geo_component"}, call("geo_component")).leaf = true
	entry({"admin", "services", "shadowsocksr", "geo_local_status"}, call("geo_local_status")).leaf = true
	entry({"admin", "services", "shadowsocksr", "geo_status"}, call("geo_status")).leaf = true
	entry({"admin", "services", "shadowsocksr", "geo_upgrade"}, call("geo_upgrade")).leaf = true

	-- Clash
	entry({"admin", "services", "shadowsocksr", "clash_panel"}, call("clash_panel")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clash_groups"}, call("clash_groups")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clash_switch"}, call("clash_switch")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clash_refresh"}, call("clash_refresh")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clash_reset_defaults"}, call("clash_reset_defaults")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clash_client_policies"}, call("clash_client_policies")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clash_client_rule_save"}, call("clash_client_rule_save")).leaf = true
	entry({"admin", "services", "shadowsocksr", "clash_client_rule_clear"}, call("clash_client_rule_clear")).leaf = true

	-- 证书
	entry({"admin", "services", "shadowsocksr", "fetch_certsha256"}, call("fetch_certsha256")).leaf = true
	entry({"admin", "services", "shadowsocksr", "fetch_certbyname"}, call("fetch_certbyname")).leaf = true

	-- Dashboard
	entry({"admin", "services", "shadowsocksr", "dashboard_type"}, call("action_dashboard_type")).leaf = true
	entry({"admin", "services", "shadowsocksr", "switch_dashboard"}, call("action_switch_dashboard")).leaf = true
	entry({"admin", "services", "shadowsocksr", "delete_dashboard"}, call("action_delete_dashboard")).leaf = true
	entry({"admin", "services", "shadowsocksr", "default_dashboard"}, call("action_default_dashboard")).leaf = true

	-- 备份
	entry({"admin", "services", "shadowsocksr", "backup"}, call("create_backup")).leaf = true
end

local function require_post_method(err_payload)
	local method = (luci.http.getenv("REQUEST_METHOD") or ""):upper()
	if method ~= "POST" then
		luci.http.status(405, "Method Not Allowed")
		luci.http.header("Allow", "POST")
		luci.http.prepare_content("application/json")
		luci.http.write_json(err_payload)
		return false
	end
	return true
end

-- ============================================================
-- 订阅
-- ============================================================
local function is_subscribe_pid_alive()
	local pid_str = trim(nixio.fs.readfile(SUBSCRIBE_PID_FILE) or "")
	local pid = tonumber(pid_str)
	if not pid or pid <= 1 then
		return false
	end
	return nixio.fs.access("/proc/" .. tostring(pid))
end

local function is_subscribe_locked()
	if not nixio.fs.access(SUBSCRIBE_LOCK_FILE) then
		return false
	end
	return luci.sys.call("flock -n " .. luci.util.shellquote(SUBSCRIBE_LOCK_FILE) .. " true >/dev/null 2>&1") ~= 0
end

local function read_log_tail(max_bytes)
	max_bytes = max_bytes or 131072
	local f = io.open("/var/log/ssrplus.log", "r")
	if not f then
		return ""
	end
	local size = f:seek("end") or 0
	if size > max_bytes then
		f:seek("set", size - max_bytes)
	else
		f:seek("set", 0)
	end
	local content = f:read("*a") or ""
	f:close()
	return content
end

function subscribe()
	local sid = trim(luci.http.formvalue("sid") or "")
	if sid ~= "" and not is_valid_sid(sid) then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 1, error = "invalid_sid" })
		return
	end

	-- 避免重复并发执行：若已有订阅任务正在运行或持有锁，直接通知前端接管轮询
	if is_subscribe_pid_alive() or is_subscribe_locked() then
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, async = true, started = true, running = true, already_running = true })
		return
	end

	nixio.fs.remove(SERVER_DETECT_CACHE)
	nixio.fs.mkdirr("/var/lock")
	nixio.fs.mkdirr("/var/log")
	nixio.fs.mkdirr("/var/run")
	nixio.fs.writefile("/var/log/ssrplus.log", "")
	nixio.fs.writefile(SUBSCRIBE_STATUS_FILE, json.stringify({
		running = true,
		code = -1,
		started_at = os.time(),
		sid = sid
	}))

	local runner = [[sh -c 'exec 9>"$1"; flock -n 9 || exit 0; echo $$ > "$2"; if [ -n "$4" ]; then /usr/bin/lua /usr/share/shadowsocksr/subscribe.lua "$4" >>/var/log/ssrplus.log 2>&1 9>&-; else /usr/bin/lua /usr/share/shadowsocksr/subscribe.lua >>/var/log/ssrplus.log 2>&1 9>&-; fi; rc=$?; printf "{\"running\":false,\"code\":%d,\"finished_at\":%s}\n" "$rc" "$(date +%s)" > "$3.tmp" && mv -f "$3.tmp" "$3"; rm -f "$2"' _ ]]
		.. luci.util.shellquote(SUBSCRIBE_LOCK_FILE) .. " "
		.. luci.util.shellquote(SUBSCRIBE_PID_FILE) .. " "
		.. luci.util.shellquote(SUBSCRIBE_STATUS_FILE) .. " "
		.. luci.util.shellquote(sid) .. " </dev/null >/dev/null 2>&1 &"
	local rc = luci.sys.call(runner)
	luci.http.prepare_content("application/json")
	if rc ~= 0 then
		nixio.fs.writefile(SUBSCRIBE_STATUS_FILE, json.stringify({
			running = false,
			code = rc,
			finished_at = os.time(),
			error = "spawn_failed"
		}))
		luci.http.write_json({ ret = rc, async = true, started = false, running = false, error = "spawn_failed" })
		return
	end
	luci.http.write_json({ ret = 0, async = true, started = true, running = true })
end

function subscribe_status()
	local raw = nixio.fs.readfile(SUBSCRIBE_STATUS_FILE)
	local st = (raw and raw ~= "") and json.parse(raw) or nil
	local running = false
	local code = 0

	if type(st) == "table" then
		running = st.running == true
		code = tonumber(st.code) or 0
		if running and not is_subscribe_pid_alive() then
			local started_at = tonumber(st.started_at) or 0
			if started_at > 0 and (os.time() - started_at) > 2 then
				running = false
				code = 1
				nixio.fs.writefile(SUBSCRIBE_STATUS_FILE, json.stringify({
					running = false,
					code = 1,
					finished_at = os.time(),
					error = "aborted"
				}))
			end
		end
	elseif is_subscribe_pid_alive() then
		running = true
		code = -1
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		running = running,
		code = code,
		log = read_log_tail(131072)
	})
end

function save_order()
	if not require_post_method({ ret = 0, error = "method_not_allowed" }) then
		return
	end

	local c = fresh_uci()
	local order = luci.http.formvalue("order") or ""
	local page = parse_nonnegative_int(luci.http.formvalue("page")) or 1
	local page_size = parse_nonnegative_int(luci.http.formvalue("page_size")) or 0
	local sids = {}
	local all_sections = {}
	local server_sections = {}
	local server_positions = {}
	local section_index = {}
	local page_start
	local page_end

	for sid in order:gmatch("%S+") do
		if is_valid_sid(sid) and c:get("shadowsocksr", sid) == "servers" and not section_index[sid] then
			sids[#sids + 1] = sid
			section_index[sid] = true
		end
	end

	c:foreach("shadowsocksr", nil, function(section)
		all_sections[#all_sections + 1] = section[".name"]
		if section[".type"] == "servers" then
			server_sections[#server_sections + 1] = section[".name"]
			server_positions[#server_positions + 1] = #all_sections
		end
	end)

	page_start = 1
	page_end = #server_sections
	if page_size > 0 then
		page_start = ((math.max(page, 1) - 1) * page_size) + 1
		page_end = math.min(page_start + page_size - 1, #server_sections)
	end

	local page_sections = {}
	local page_lookup = {}
	for index = page_start, page_end do
		local sid = server_sections[index]
		if sid then
			page_sections[#page_sections + 1] = sid
			page_lookup[sid] = true
		end
	end

	local valid = #sids > 0 and #sids == #page_sections
	if valid then
		for _, sid in ipairs(sids) do
			if not page_lookup[sid] then
				valid = false
				break
			end
		end
	end

	if valid then
		if type(c.reorder) == "function" then
			for offset, sid in ipairs(sids) do
				local absolute_index = page_start + offset - 1
				local position = server_positions[absolute_index]
				if not position or not c:reorder("shadowsocksr", sid, position - 1) then
					valid = false
					break
				end
				all_sections[position] = sid
			end
			if valid then
				valid = c:commit("shadowsocksr") and true or false
			end
			if not valid then
				c:unload("shadowsocksr")
			end
		else
			for offset, sid in ipairs(sids) do
				local absolute_index = page_start + offset - 1
				local position = server_positions[absolute_index]
				if not position then
					valid = false
					break
				end

				local cmd = string.format(
					"uci -q reorder %s=%d >/dev/null 2>&1",
					luci.util.shellquote("shadowsocksr." .. sid),
					position - 1
				)

				if luci.sys.call(cmd) ~= 0 then
					valid = false
					break
				end
				all_sections[position] = sid
			end
			if valid then
				valid = luci.sys.call("uci -q commit shadowsocksr >/dev/null 2>&1") == 0
			end
			if not valid then
				luci.sys.call("uci -q revert shadowsocksr >/dev/null 2>&1")
			end
		end
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		ret = valid and 1 or 0,
		count = #sids,
		page = page,
		page_size = page_size
	})
end

function act_delete_node()
	if not require_post_method({ ret = 0, error = "method_not_allowed" }) then
		return
	end

	local sid = trim(luci.http.formvalue("sid"))

	if not is_valid_sid(sid) then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "invalid_sid" })
		return
	end

	local c = fresh_uci()
	-- 检查 section 类型，防止误删非 servers section
	if c:get("shadowsocksr", sid) ~= "servers" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "invalid_sid" })
		return
	end

	-- 删除前保存节点的 Clash YAML 信息。
	local clash_path = trim(c:get("shadowsocksr", sid, "clash_path") or "")
	local yaml_upload = trim(c:get("shadowsocksr", sid, "yaml_upload") or "")

	-- 删除 UCI 节点并提交（仅修改内存游标，失败时 unload 不污染外部 delta）
	if not c:delete("shadowsocksr", sid) then
		c:unload("shadowsocksr")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "delete failed" })
		return
	end

	if not c:commit("shadowsocksr") then
		c:unload("shadowsocksr")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "commit failed" })
		return
	end

	local iter = nixio.fs.glob("/etc/ssrplus/clash/" .. sid .. ".*")
	if iter then
		for file in iter do
			nixio.fs.remove(file)
		end
	end

	-- 删除节点关联的 MD5 YAML 文件。
	if yaml_upload == "1" and clash_path:match("^/etc/ssrplus/clash/%x+%.yaml$") then
		local hash = clash_path:match("/([%x]+)%.yaml$")
		if hash and #hash == 32 then
			-- 检查其他节点是否仍然引用该 YAML 文件。
			local in_use = false
			local check_uci = fresh_uci()
			check_uci:foreach("shadowsocksr", "servers", function(section)
				if section[".name"] ~= sid and section.clash_path == clash_path then
					in_use = true
					return false
				end
			end)
			if not in_use then
				nixio.fs.remove(clash_path)
			end
		end
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({ ret = 1, sid = sid })
end

function add_subscribe_item()
	if not require_post_method({ ret = 0, error = "method_not_allowed" }) then
		return
	end

	local c = fresh_uci()
	local sid = c:add("shadowsocksr", "server_subscribe_item")

	if not sid or sid == "" or not is_valid_sid(sid) then
		c:unload("shadowsocksr")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "add failed" })
		return
	end

	local alias = string.format("Subscribe %s", sid:sub(-4))
	if not c:set("shadowsocksr", sid, "enabled", "1")
		or not c:set("shadowsocksr", sid, "alias", alias)
		or not c:commit("shadowsocksr") then
		c:unload("shadowsocksr")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "commit failed" })
		return
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({ ret = 1, sid = sid, alias = alias, enabled = "1" })
end

function delete_subscribe_item()
	if not require_post_method({ ret = 0, error = "method_not_allowed" }) then
		return
	end

	local sid = trim(luci.http.formvalue("sid"))
	if not is_valid_sid(sid) then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "invalid_sid" })
		return
	end

	local c = fresh_uci()
	-- 类型校验：必须是 server_subscribe_item
	if c:get("shadowsocksr", sid) ~= "server_subscribe_item" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "invalid_sid" })
		return
	end

	if not c:delete("shadowsocksr", sid) or not c:commit("shadowsocksr") then
		c:unload("shadowsocksr")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "commit failed" })
		return
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({ ret = 1, sid = sid })
end

function toggle_subscribe_item_enabled()
	if not require_post_method({ ret = 0, error = "method_not_allowed" }) then
		return
	end

	local sid = trim(luci.http.formvalue("sid"))
	local field = luci.http.formvalue("field")
	local value = luci.http.formvalue("value")

	-- 兼容旧调用方式（只传 enabled）
	if not field then
		field = "enabled"
		value = luci.http.formvalue("enabled") == "1" and "1" or "0"
	end

	-- 参数校验
	if not is_valid_sid(sid) then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "invalid_sid" })
		return
	end

	-- 白名单：只允许以下字段
	local allowed_fields = { enabled = true, alias = true, url = true }
	if not allowed_fields[field] then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "unsupported field" })
		return
	end

	-- 处理字段值（剥离换行符，避免单行 UCI 值损坏）
	if field == "enabled" then
		value = (value == "1" or value == "true") and "1" or "0"
	elseif field == "alias" or field == "url" then
		value = sanitize_single_line(value)
	end

	local c = fresh_uci()
	if c:get("shadowsocksr", sid) ~= "server_subscribe_item" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "invalid_sid" })
		return
	end

	local ok
	if value == "" and (field == "alias" or field == "url") then
		c:delete("shadowsocksr", sid, field)
		ok = c:commit("shadowsocksr")
	else
		ok = c:set("shadowsocksr", sid, field, value) and c:commit("shadowsocksr")
	end
	if not ok then
		c:unload("shadowsocksr")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = 0, error = "commit failed" })
		return
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({ ret = 1, sid = sid, field = field, value = value })
end

-- ============================================================
-- Dashboard 面板管理
-- ============================================================
local DASHBOARD_MAP = {
	dashboard  = { name = "Dashboard",  key = "dashboard",  path = "/usr/share/shadowsocksr/ui/dashboard"  },
	yacd       = { name = "Yacd",       key = "yacd",       path = "/usr/share/shadowsocksr/ui/yacd"       },
	metacubexd = { name = "Metacubexd", key = "metacubexd", path = "/usr/share/shadowsocksr/ui/metacubexd" },
	zashboard  = { name = "Zashboard",  key = "zashboard",  path = "/usr/share/shadowsocksr/ui/zashboard"  }
}

local DASHBOARD_TYPES = {
	Official = true,
	Meta = true
}

local function resolve_dashboard(raw_name)
	local key = trim(raw_name or ""):lower()
	return DASHBOARD_MAP[key]
end

local function normalize_dashboard_type(raw_type)
	local val = trim(raw_type or "")
	if DASHBOARD_TYPES[val] then
		return val
	end
	return "Official"
end

function action_switch_dashboard()
	if not require_post_method({ download_state = 1, success = false, error = "method_not_allowed" }) then
		return
	end

	local panel = resolve_dashboard(luci.http.formvalue("name"))
	local switch_type = trim(luci.http.formvalue("type") or "")

	if not panel or not DASHBOARD_TYPES[switch_type] then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			download_state = 1,
			success = false,
			error = "invalid_param"
		})
		return
	end

	local switch_name = panel.name
	local state = luci.sys.call(string.format(
		"/usr/share/shadowsocksr/update_dashboard.sh %s %s >/dev/null 2>&1",
		luci.util.shellquote(switch_name), luci.util.shellquote(switch_type)
	))
	local download_code = tonumber(state) or 1

	-- 写日志
	nixio.fs.mkdirr("/var/log")
	local f = io.open("/var/log/ssrplus.log", "a")
	if f then
		local result
		if download_code == 0 then
			result = os.date("%Y-%m-%d %H:%M:%S: ") ..
				string.format("Control Panel【%s - %s】Download Successful!", switch_name, switch_type)
		elseif download_code == 2 then
			result = os.date("%Y-%m-%d %H:%M:%S: ") ..
				string.format("Control Panel【%s - %s】Unzip Error!", switch_name, switch_type)
		else
			result = os.date("%Y-%m-%d %H:%M:%S: ") ..
				string.format("Control Panel【%s - %s】Download Error!", switch_name, switch_type)
		end
		f:write(result .. "\n")
		f:close()
	end

	if download_code == 0 then
		-- 仅 Dashboard / Yacd 有 Official/Meta 版本字段；Metacubexd / Zashboard 无需改写 UCI
		local uci_ok = true
		if switch_name == "Dashboard" or switch_name == "Yacd" then
			local c = fresh_uci()
			local gsid = c:get_first("shadowsocksr", "global")
			local opt = (switch_name == "Dashboard") and "dashboard_type" or "yacd_type"
			if gsid and c:set("shadowsocksr", gsid, opt, switch_type) and c:commit("shadowsocksr") then
				uci_ok = true
			else
				c:unload("shadowsocksr")
				uci_ok = false
			end
		end

		if not uci_ok then
			luci.http.status(500, "Internal Server Error")
			luci.http.prepare_content("application/json")
			luci.http.write_json({
				download_state = 1,
				success = false,
				uci_ok = false,
				error = "commit_failed"
			})
			return
		end
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		download_state = download_code,
		success = (download_code == 0),
		uci_ok = (download_code == 0)
	})
end

function action_delete_dashboard()
	if not require_post_method({ delete_state = 0, success = false, error = "method_not_allowed" }) then
		return
	end
	local panel = resolve_dashboard(luci.http.formvalue("name"))
	if not panel then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			delete_state = 0,
			success = false,
			error = "invalid_panel"
		})
		return
	end
	-- 与 update_dashboard.sh 共用 flock 锁文件。
	-- 注意：锁文件不能在释放时删除，否则可能产生不同 inode，
	-- 导致并发进程分别锁定不同的文件对象。
	local lock_dir = "/tmp/lock"
	local lock_file = lock_dir .. "/shadowsocksr_dashboard.lock"
	if not nixio.fs.mkdirr(lock_dir) then
		luci.http.status(500, "Internal Server Error")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			delete_state = 0,
			success = false,
			error = "lock_directory_failed"
		})
		return
	end

	local lock_pid_raw = nixio.getpid()
	local lock_pid = tostring(lock_pid_raw)
	local shellquote = luci.util.shellquote

	-- 为本次请求创建独立的临时目录。
	--
	-- 使用 mkdir 的原子创建语义避免随机文件名碰撞：
	-- 只有成功创建目录的请求才能使用该目录。
	--
	-- 不在每次请求时重新调用 math.randomseed()，
	-- 避免重置 Lua 进程的全局随机数状态。
	local lock_token = nil
	local lock_pid_dir = nil
	local lock_pid_file = nil
	for _ = 1, 20 do
		local token = lock_pid
			.. "."
			.. tostring(os.time() or 0)
			.. "."
			.. tostring(math.floor(
				((os.clock() or 0) % 1) * 1000000
			))
			.. "."
			.. tostring(math.random(100000, 999999))
		local candidate_dir = lock_dir
			.. "/.ssrplus_dashboard."
			.. token
		if nixio.fs.mkdir(candidate_dir) then
			lock_token = token
			lock_pid_dir = candidate_dir
			lock_pid_file = candidate_dir .. "/holder.pid"
			break
		end
	end
	if not lock_pid_dir then
		luci.http.status(500, "Internal Server Error")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			delete_state = 0,
			success = false,
			error = "lock_directory_failed"
		})
		return
	end
	local lock_holder_pid = nil
	local lock_acquired = false
	-- 检查指定 PID 是否仍然是本次请求启动的锁辅助进程。
	--
	-- 不能只检查 /proc/<pid> 是否存在：
	-- 原辅助进程退出后，PID 可能被系统重新分配给其他进程。
	--
	-- 辅助脚本的命令行包含本次请求专属的 PID 文件路径，
	-- 用它进一步确认进程身份。
	local function is_lock_holder_alive(pid)
		if not pid or not tostring(pid):match("^%d+$") then
			return false
		end
		local cmdline = nixio.fs.readfile(
			"/proc/" .. tostring(pid) .. "/cmdline"
		)
		if not cmdline or cmdline == "" then
			return false
		end
		return cmdline:find(lock_pid_file, 1, true) ~= nil
	end
	-- 只清理本次请求创建的临时文件和目录。
	-- 不删除与 update_dashboard.sh 共用的锁文件。
	local function cleanup_lock_pid_files()
		if lock_pid_file then
			nixio.fs.remove(lock_pid_file)
		end
		if lock_pid_dir then
			luci.sys.call("rmdir " .. shellquote(lock_pid_dir) .. " >/dev/null 2>&1")
		end
	end
	-- 启动一个使用 BusyBox 兼容 flock -x -n 持锁的辅助进程。
	--
	-- 辅助进程：
	-- 1. 打开与 update_dashboard.sh 相同的锁文件，以 flock -x -n + 整数 sleep 1 最多重试 5 秒（兼容 OpenWrt BusyBox）。
	-- 2. 持锁进程即自身（$$），写入自己的 PID，供 Lua 请求进程识别与精准终止。
	-- 3. 子进程 sleep 关闭 fd 9（9>&-），trap 配合 wait 可响应 SIGTERM 秒级退出释放锁。
	-- 4. 当前请求进程异常退出后，辅助进程最迟 1 秒内检测到 /proc/<pid> 消失并自动释放锁。
	local holder_script = [[
	exec 9>>"$1" || exit 1

	waited=0
	while ! flock -x -n 9 2>/dev/null; do
		[ "$waited" -ge 5 ] && exit 1
		sleep 1
		waited=$((waited + 1))
	done

	printf '%s\n' "$$" > "$2" || exit 1

	spid=""
	trap '[ -n "$spid" ] && kill "$spid" 2>/dev/null; exit 0' TERM INT HUP

	while [ -d "/proc/$3" ]; do
		sleep 1 9>&- &
		spid=$!
		wait "$spid"
	done
	]]

	-- 辅助进程命令行携带 lock_pid_file（$2），便于 is_lock_holder_alive() 校验身份。
	local launch_cmd = "sh -c "
		.. shellquote(holder_script)
		.. " _ "
		.. shellquote(lock_file)
		.. " "
		.. shellquote(lock_pid_file)
		.. " "
		.. shellquote(lock_pid)
		.. " >/dev/null 2>&1 </dev/null &"
	local launch_rc = luci.sys.call(launch_cmd)
	if launch_rc ~= 0 then
		cleanup_lock_pid_files()
		luci.http.status(500, "Internal Server Error")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			delete_state = 0,
			success = false,
			error = "lock_start_failed"
		})
		return
	end
	-- 最多等待 6 秒（略长于辅助进程 5 秒的 flock -x -n 重试窗口，低于前端 15 秒超时）。
	for _ = 1, 60 do
		local raw_pid = nixio.fs.readfile(lock_pid_file)
		if raw_pid then
			local holder_pid = trim(raw_pid):match("^(%d+)$")
			if holder_pid and holder_pid ~= lock_pid and is_lock_holder_alive(holder_pid) then
				lock_holder_pid = holder_pid
				lock_acquired = true
				break
			end
		end
		nixio.nanosleep(0, 100000000)
	end
	if not lock_acquired then
		-- 抢锁超时后辅助进程自行退出且不会写入 PID 文件，仅清理本次请求的临时目录。
		cleanup_lock_pid_files()
		luci.http.status(503, "Service Unavailable")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			delete_state = 0,
			success = false,
			error = "busy"
		})
		return
	end

	local response_started = false
	local responded = false
	local quarantine_path = nil
	local directory_quarantined = false
	local uci_committed = false
	-- 统一响应出口。
	--
	-- response_started：
	-- 表示已经开始调用 HTTP 响应 API。
	-- 一旦进入该阶段，即使响应 API 抛出异常，也不再尝试
	-- 发送第二份响应，避免重复输出或破坏已有响应。
	--
	-- responded：
	-- 表示 write_json() 已正常返回。
	local function respond(status_code, status_text, payload)
		if response_started or responded then
			return false
		end
		-- 在调用第一个 HTTP 响应 API 之前设置状态。
		-- status()、prepare_content() 和 write_json() 都可能
		-- 在产生部分响应输出后抛出异常，因此不能安全重试。
		response_started = true
		if status_code then
			luci.http.status(status_code, status_text or "Error")
		end

		luci.http.prepare_content("application/json")
		luci.http.write_json(payload)

		responded = true
		return true
	end
	-- 尝试恢复被临时重命名的面板目录。
	local function restore_dashboard()
		if not directory_quarantined or not quarantine_path then
			return true
		end
		-- 原目录已经存在时，不覆盖原目录。
		if nixio.fs.access(panel.path) then
			return false
		end
		local restored = os.rename(quarantine_path, panel.path)
		if restored then
			directory_quarantined = false
			return true
		end
		return false
	end
	-- 释放本次请求持有的 flock。
	-- 只终止本次请求启动的辅助进程，不删除共享锁文件。
	local function release_lock()
		if not lock_holder_pid then
			cleanup_lock_pid_files()
			return true
		end
		local pid = lock_holder_pid
		-- 再次确认 PID 文件仍属于本次请求。
		local current_pid = trim(
			nixio.fs.readfile(lock_pid_file) or ""
		)
		if current_pid ~= pid then
			-- PID 文件已经变化时，不再尝试终止进程。
			-- 保留现场，避免误杀其他进程。
			return false
		end
		-- 如果原辅助进程已经退出，或者 PID 已被重新分配，
		-- 不再向该 PID 发送信号。
		if is_lock_holder_alive(pid) then
			luci.sys.call("kill -TERM " .. pid .. " >/dev/null 2>&1")
		end
		-- 等待辅助进程退出，使 flock 释放锁。
		-- 每次检查都验证进程身份，而不只是检查 /proc/PID。
		local released = false
		for _ = 1, 30 do
			if not is_lock_holder_alive(pid) then
				released = true
				break
			end
			nixio.nanosleep(0, 100000000)
		end
		-- 辅助进程仍然存在时，不删除 PID 文件和目录，
		-- 保留现场供后续排查。
		if not released then
			return false
		end
		-- 再次确认 PID 文件仍属于本次请求。
		local final_pid = trim(
			nixio.fs.readfile(lock_pid_file) or ""
		)
		if final_pid ~= pid then
			return false
		end
		cleanup_lock_pid_files()
		return true
	end
	local ok, err = pcall(function()
		if not isdirectory(panel.path) then
			respond(nil, nil, {
				delete_state = 0,
				success = false,
				error = "panel_not_installed"
			})
			return
		end
		-- 统计当前已安装面板数量。
		local existing_panels = 0
		for _, info in pairs(DASHBOARD_MAP) do
			if isdirectory(info.path) then
				existing_panels = existing_panels + 1
			end
		end
		if existing_panels <= 1 then
			respond(nil, nil, {
				delete_state = 0,
				success = false,
				error = "Cannot delete the last remaining dashboard"
			})
			return
		end
		-- 生成同级临时目录名称。
		-- 同级重命名避免跨文件系统操作。
		for _ = 1, 10 do
			local suffix = lock_token
				.. "."
				.. tostring(math.random(100000, 999999))

			local candidate = panel.path .. ".delete." .. suffix

			if not nixio.fs.access(candidate) then
				quarantine_path = candidate
				break
			end
		end
		if not quarantine_path then
			respond(500, "Internal Server Error", {
				delete_state = 0,
				success = false,
				error = "temporary_path_failed"
			})
			return
		end
		-- 临时移走原面板目录。
		local renamed = os.rename(panel.path, quarantine_path)
		if not renamed then
			respond(500, "Internal Server Error", {
				delete_state = 0,
				success = false,
				error = "rename_failed"
			})
			return
		end
		directory_quarantined = true
		-- 修改并提交 UCI。
		local c = fresh_uci()
		local gsid = c:get_first("shadowsocksr", "global")
		-- 没有 global section 时拒绝继续删除，
		-- 避免面板删除后 UCI 配置仍引用该面板。
		local uci_ok = gsid ~= nil
		if gsid then
			local uci_call_ok, uci_result = pcall(function()
				local changed = false
				if panel.name == "Dashboard" then
					if not c:set("shadowsocksr", gsid, "dashboard_type", "Official") then
						return false
					end
					changed = true
				elseif panel.name == "Yacd" then
					if not c:set("shadowsocksr", gsid, "yacd_type", "Official") then
						return false
					end
					changed = true
				end

				local default_dashboard = trim(
					c:get("shadowsocksr", gsid, "default_dashboard") or ""
				):lower()

				if default_dashboard == panel.key then
					if not c:delete("shadowsocksr", gsid, "default_dashboard") then
						return false
					end
					changed = true
				end

				if not changed then
					return true
				end

				return c:commit("shadowsocksr")
			end)
			-- 只有抛出异常或明确返回 false 才视为失败。
			-- 若 commit 返回 nil，尝试通过 cursor:error() 进一步判定，
			-- 避免 UCI 写失败却被误判为成功。
			if not uci_call_ok or uci_result == false then
				pcall(function()
					c:unload("shadowsocksr")
				end)
				uci_ok = false
			elseif uci_result == nil then
				local uci_err = nil
				pcall(function()
					if type(c.error) == "function" then
						uci_err = c:error()
					end
				end)
				if uci_err and tostring(uci_err) ~= "" then
					pcall(function()
						c:unload("shadowsocksr")
					end)
					uci_ok = false
				end
			end
		end
		if not uci_ok then
			-- UCI 提交失败，恢复原面板目录。
			local restored = restore_dashboard()
			if not restored then
				respond(500, "Internal Server Error", {
					delete_state = 0,
					success = false,
					uci_ok = false,
					restore_ok = false,
					error = "commit_failed_restore_failed"
				})
				return
			end

			respond(500, "Internal Server Error", {
				delete_state = 0,
				success = false,
				uci_ok = false,
				restore_ok = true,
				error = "commit_failed"
			})
			return
		end
		uci_committed = true
		-- UCI 已提交，删除临时目录。
		local removed = luci.sys.call("rm -rf " .. shellquote(quarantine_path) .. " >/dev/null 2>&1") == 0
		local cleanup_ok = removed and not nixio.fs.access(quarantine_path)
		if cleanup_ok then
			directory_quarantined = false
		else
			-- 清理失败不回滚已经提交的 UCI。
			-- 记录残留目录路径，供管理员后续检查。
			if luci.util and luci.util.perror then
				luci.util.perror("SSR-Plus dashboard cleanup failed: " .. tostring(quarantine_path))
			end
		end

		local response = {
			delete_state = 1,
			success = true,
			uci_ok = true,
			cleanup_ok = cleanup_ok
		}
		if not cleanup_ok then
			response.error = "cleanup_failed"
		end
		respond(nil, nil, response)
	end)

	-- 捕获异常。
	if not ok then
		-- UCI 尚未提交时，异常情况下尝试恢复原目录。
		if directory_quarantined and not uci_committed then
			local restored = false

			local restore_ok, restore_result = pcall(restore_dashboard)
			if restore_ok then
				restored = restore_result
			end

			if not restored then
				err = tostring(err) .. "; dashboard directory restore failed"
				if luci.util and luci.util.perror then
					luci.util.perror("SSR-Plus dashboard restore failed: " .. tostring(quarantine_path))
				end
			end
		end

		-- 只记录服务端异常，不向前端暴露内部路径。
		if luci.util and luci.util.perror then
			luci.util.perror(
				"SSR-Plus dashboard deletion failed: " .. tostring(err)
			)
		end

		-- 只有尚未开始调用 HTTP 响应 API，才尝试补发 500。
		if not response_started and not responded then
			local response_ok, response_err = pcall(function()
				respond(500, "Internal Server Error", {
					delete_state = 0,
					success = false,
					error = "internal_error"
				})
			end)
			if not response_ok and luci.util and luci.util.perror then
				luci.util.perror("SSR-Plus dashboard error response failed: " .. tostring(response_err))
			end
		end
	end

	-- 无论成功或失败，都尝试释放本次请求持有的锁。
	local release_ok, release_result = pcall(release_lock)

	if not release_ok or not release_result then
		if luci.util and luci.util.perror then
			luci.util.perror(
				"SSR-Plus dashboard lock release failed: "
				.. tostring(release_result)
			)
		end
	end
end

function action_dashboard_type()
	local c = fresh_uci()
	local dashboard_type = normalize_dashboard_type(c:get_first("shadowsocksr", "global", "dashboard_type"))
	local yacd_type = normalize_dashboard_type(c:get_first("shadowsocksr", "global", "yacd_type"))

	local default_panel = resolve_dashboard(c:get_first("shadowsocksr", "global", "default_dashboard"))
	local default_dashboard = ""
	if default_panel and isdirectory(default_panel.path) then
		default_dashboard = default_panel.key
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		dashboard_type    = dashboard_type,
		yacd_type         = yacd_type,
		yacd              = isdirectory(DASHBOARD_MAP.yacd.path),
		dashboard         = isdirectory(DASHBOARD_MAP.dashboard.path),
		metacubexd        = isdirectory(DASHBOARD_MAP.metacubexd.path),
		zashboard         = isdirectory(DASHBOARD_MAP.zashboard.path),
		default_dashboard = default_dashboard
	})
end

function action_default_dashboard()
	if not require_post_method({ success = false, error = "method_not_allowed" }) then
		return
	end

	local panel = resolve_dashboard(luci.http.formvalue("name"))
	if not panel then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			success = false,
			error = "invalid_panel"
		})
		return
	end

	if not isdirectory(panel.path) then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			success = false,
			error = "panel_not_installed"
		})
		return
	end

	local c = fresh_uci()
	local gsid = c:get_first("shadowsocksr", "global")
	local uci_ok = false
	if gsid and c:set("shadowsocksr", gsid, "default_dashboard", panel.key) and c:commit("shadowsocksr") then
		uci_ok = true
	else
		c:unload("shadowsocksr")
	end

	if not uci_ok then
		luci.http.status(500, "Internal Server Error")
		luci.http.prepare_content("application/json")
		luci.http.write_json({
			success = false,
			uci_ok = false,
			error = "commit_failed"
		})
		return
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		success = true,
		uci_ok = true,
		default_dashboard = panel.key
	})
end

-- ============================================================
-- 组件更新
-- ============================================================
function component_status()
	local component = luci.http.formvalue("component")
	local data, status, err = read_component_state(component, "info")
	if not data then
		luci.http.status(status or 500, "Bad Request")
		write_component_json({component = component, error = err or "bad_request"})
		return
	end
	write_component_json(data)
end

function component_local_status()
	local component = luci.http.formvalue("component")
	local data, status, err = read_component_state(component, "local_info")
	if not data then
		luci.http.status(status or 500, "Bad Request")
		write_component_json({component = component, error = err or "bad_request"})
		return
	end
	write_component_json(data)
end

function component_set_mirror()
	local mirror = luci.http.formvalue("mirror") or "direct"
	local allowed = {
		direct = true,
		["gh-proxy"] = true,
		["gh-proxy_org"] = true,
		ghproxy_link = true,
		ghfast = true,
		jsdelivr = true
	}

	if not allowed[mirror] then
		mirror = "direct"
	end

	local c = fresh_uci()
	local gsid = c:get_first("shadowsocksr", "global")
	if gsid then
		c:set("shadowsocksr", gsid, "component_mirror", mirror)
		c:commit("shadowsocksr")
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({ ret = 1, mirror = mirror })
end

function component_upgrade()
	local component = luci.http.formvalue("component")
	local data, status, err = read_component_state(component, "upgrade")
	if not data then
		luci.http.status(status or 500, "Bad Request")
		write_component_json({component = component, error = err or "bad_request", success = "0"})
		return
	end

	local info = read_component_state(component, "info")
	if info then
		for key, value in pairs(info) do
			if data[key] == nil or data[key] == "" then
				data[key] = value
			end
		end
		if data.success == "1" then
			data.can_upgrade = info.can_upgrade
		end
	end

	write_component_json(data)
end

-- ============================================================
-- Geo 更新
-- ============================================================
function geo_status()
	local component = luci.http.formvalue("component")
	local data, status, err = read_geo_state(component, "info")
	if not data then
		luci.http.status(status or 500, "Bad Request")
		write_geo_json({component = component, error = err or "bad_request"})
		return
	end
	write_geo_json(data)
end

function geo_component()
	local component = {}
	for _, item in ipairs(SUPPORTED_GEO_COMPONENTS) do
		local available = true
		if item.require then
			available = nixio.fs.access(item.require)
		end
		if available then
			table.insert(component, item.name)
		end
	end
	write_geo_json({ component = component })
end

function geo_local_status()
	local component = luci.http.formvalue("component")
	local data, status, err = read_geo_state(component, "local_info")
	if not data then
		luci.http.status(status or 500, "Bad Request")
		write_geo_json({component = component, error = err or "bad_request"})
		return
	end
	write_geo_json(data)
end

function geo_upgrade()
	local component = luci.http.formvalue("component")
	local data, status, err = read_geo_state(component, "upgrade")
	if not data then
		luci.http.status(status or 500, "Bad Request")
		write_geo_json({component = component, error = err or "bad_request", success = "0"})
		return
	end

	local info = read_geo_state(component, "info")
	if info then
		for key, value in pairs(info) do
			if data[key] == nil or data[key] == "" then
				data[key] = value
			end
		end
		if data.success == "1" then
			data.can_upgrade = info.can_upgrade
		end
	end

	write_geo_json(data)
end

-- ============================================================
-- 状态
-- ============================================================
function act_status()
	local e = {}
	e.running = global_client_running()
	if e.running then
		e.status_text = get_running_status_text()
	end
	luci.http.prepare_content("application/json")
	luci.http.write_json(e)
end

function act_status_info()
	local c = fresh_uci()
	local process_list = luci.sys.exec("busybox ps -w 2>/dev/null || busybox ps") or ""
	local global_server = c:get_first("shadowsocksr", "global", "global_server", "nil")
	local global_type = global_server ~= "nil" and (c:get("shadowsocksr", global_server, "type") or "") or ""
	local global_socks_enabled = c:get_first("shadowsocksr", "socks5_proxy", "enabled", "0") == "1"
	local global_socks_server = c:get_first("shadowsocksr", "socks5_proxy", "server", "nil")
	local global_http_enabled = c:get_first("shadowsocksr", "http_proxy", "enabled", "0") == "1"
	local has_3proxy = nixio.fs.access("/usr/bin/3proxy") or nixio.fs.access("/usr/libexec/3proxy") or nixio.fs.access("/bin/3proxy")
	local pdnsd_mode = c:get_first("shadowsocksr", "global", "pdnsd_enable", "0")

	local redir_run = false
	local reudp_run = false
	local sock5_run = false
	local http_run = false
	local server_run = false
	local kcptun_run = false
	local pdnsd_run = false

	if process_list:find("udp.only.ssr.reudp") then
		reudp_run = true
	end
	if process_list:find("tcp.only.ssr.retcp") then
		redir_run = true
	end
	if process_list:find("tcp.udp.ssr.local") then
		sock5_run = true
	end
	if has_3proxy and process_list:find("3proxy%-ssr%-http%.cfg") then
		http_run = true
	end
	if process_list:find("tcp.udp.ssr.retcp") then
		redir_run = true
		reudp_run = true
	end
	if process_list:find("local.ssr.retcp") then
		redir_run = true
		sock5_run = true
	end
	if process_list:find("local.udp.ssr.retcp") then
		reudp_run = true
		redir_run = true
		sock5_run = true
	end
	if global_type == "socks5" and process_list:find("ipt2socks") then
		if process_list:find("%-T") or process_list:find("%-%-tcp%-only") then
			redir_run = true
		end
		if process_list:find("%-U") or process_list:find("%-%-udp%-only") then
			reudp_run = true
		end
		if global_socks_enabled and (global_socks_server == "same" or global_socks_server == global_server) then
			sock5_run = true
		end
	end
	if (global_type == "clash" or global_type == "v2ray" or global_type == "tuic" or global_type == "ss" or global_type == "ss-rust")
		and process_list:find("ssr%-retcp") then
		redir_run = true
		reudp_run = true
		if global_socks_enabled and (global_socks_server == "same" or global_socks_server == global_server) then
			sock5_run = true
		end
	end
	if (global_type == "clash" or global_type == "v2ray" or global_type == "tuic" or global_type == "ss" or global_type == "ss-rust")
		and process_list:find("mihomo")
		and (process_list:find("/clash%-") or process_list:find("/v2ray%-") or process_list:find("/tuic%-") or process_list:find("/ss%-")) then
		redir_run = true
		reudp_run = true
		if global_socks_enabled and (global_socks_server == "same" or global_socks_server == global_server) then
			sock5_run = true
		end
	end
	if has_3proxy and global_http_enabled and not http_run and process_list:find("3proxy%-ssr%-http%.cfg") then
		http_run = true
	end
	if process_list:find("kcptun.client") then
		kcptun_run = true
	end
	if process_list:find("ssr.server") or (process_list:find("mihomo") and process_list:find("/ss%-server%-")) then
		server_run = true
	end
	if process_list:find("ssrplus/bin/dns2tcp")
		or process_list:find("ssrplus/bin/mosdns")
		or process_list:find("chinadns.*127.0.0.1.*5335") then
		pdnsd_run = true
	end
	if pdnsd_mode == "7" and (global_type == "clash" or global_type == "v2ray" or global_type == "tuic" or global_type == "ss") and process_list:find("ssr%-retcp") then
		pdnsd_run = true
	end
	if pdnsd_mode == "7" and global_type == "v2ray" and process_list:find("ssr%-retcp%.json") then
		pdnsd_run = true
	end

	local restarting = false
	if nixio.fs.access("/var/lock/ssrplus.lock") then
		restarting = luci.sys.call("flock -n /var/lock/ssrplus.lock true >/dev/null 2>&1") ~= 0
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		redir_run = redir_run,
		reudp_run = reudp_run,
		pdnsd_run = pdnsd_run,
		sock5_run = sock5_run,
		http_run = http_run,
		server_run = server_run,
		kcptun_run = kcptun_run,
		restarting = restarting
	})
end

-- ============================================================
-- Clash 面板
-- ============================================================
function clash_panel()
	local sid = trim(luci.http.formvalue("sid") or "")
	local c = fresh_uci()
	if not is_valid_sid(sid) or c:get("shadowsocksr", sid) ~= "servers" or c:get("shadowsocksr", sid, "type") ~= "clash" then
		luci.http.status(404, "Not Found")
		return
	end
	luci.template.render("shadowsocksr/clash_panel", {
		sid = sid,
		alias = c:get("shadowsocksr", sid, "alias") or sid
	})
end

function clash_groups()
	local sid = luci.http.formvalue("sid")
	local groups = {}
	local active_sid = resolve_active_clash_sid(sid)
	local active = active_sid ~= nil
	if active then
		local raw = clash_api_request(active_sid, "GET", "/proxies")
		if raw then
			groups = parse_clash_groups(raw.body)
		end
	end
	luci.http.prepare_content("application/json")
	luci.http.write_json({
		active = active,
		sid = active_sid,
		groups = groups
	})
end

function clash_switch()
	local sid = luci.http.formvalue("sid")
	local group = luci.http.formvalue("group")
	local name = luci.http.formvalue("name")
	if not sid or not group or not name then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({success = false, message = "missing_params"})
		return
	end
	local active_sid = resolve_active_clash_sid(sid)
	if not active_sid then
		luci.http.status(409, "Conflict")
		luci.http.prepare_content("application/json")
		luci.http.write_json({success = false, message = "inactive"})
		return
	end
	local body = json.stringify({ name = tostring(name) })
	local path = "/proxies/" .. urlencode(group)
	local ret = clash_api_request(active_sid, "PUT", path, body)
	luci.http.prepare_content("application/json")
	luci.http.write_json({success = ret ~= nil and ret.code and ret.code >= 200 and ret.code < 300, sid = active_sid})
end

function clash_refresh()
	local sid = trim(luci.http.formvalue("sid") or "")
	local c = fresh_uci()
	if not is_valid_sid(sid) or c:get("shadowsocksr", sid) ~= "servers" or c:get("shadowsocksr", sid, "type") ~= "clash" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({success = false})
		return
	end
	local cmd = string.format("/etc/init.d/shadowsocksr clash_cache %s >/dev/null 2>&1", luci.util.shellquote(sid))
	local ok = luci.sys.call(cmd) == 0
	local reapplied = false
	if ok and is_active_clash_node(sid) then
		luci.sys.call("/etc/init.d/shadowsocksr restart >/dev/null 2>&1 &")
		reapplied = true
	end
	local cache_file = get_clash_cache_file(sid)
	luci.http.prepare_content("application/json")
	luci.http.write_json({
		success = ok,
		cached = cache_file ~= nil and nixio.fs.access(cache_file) or false,
		reapplied = reapplied
	})
end

function clash_reset_defaults()
	local sid = trim(luci.http.formvalue("sid") or "")
	local c = fresh_uci()
	if not is_valid_sid(sid) or c:get("shadowsocksr", sid) ~= "servers" or c:get("shadowsocksr", sid, "type") ~= "clash" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({success = false})
		return
	end

	local state_file = get_clash_state_file(sid)
	local cleared = false
	if state_file and nixio.fs.access(state_file) then
		cleared = nixio.fs.remove(state_file) or false
	else
		cleared = true
	end

	local reapplied = false
	if cleared and is_active_clash_node(sid) then
		luci.sys.call("/etc/init.d/shadowsocksr restart >/dev/null 2>&1 &")
		reapplied = true
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		success = cleared,
		reapplied = reapplied
	})
end

function clash_client_policies()
	local sid = trim(luci.http.formvalue("sid") or "")
	local active_sid = resolve_active_clash_sid(sid)
	local groups = {}
	if active_sid then
		local raw = clash_api_request(active_sid, "GET", "/proxies")
		if raw then
			groups = parse_clash_groups(raw.body)
		end
	end

	local policies = {}
	local seen = {}
	for _, group in ipairs(groups or {}) do
		if group.name and not seen[group.name] then
			seen[group.name] = true
			policies[#policies + 1] = {
				name = group.name,
				label = group.name,
				type = group.type or ""
			}
		end
		for _, proxy_name in ipairs(group.all or {}) do
			if proxy_name and proxy_name ~= "" and not seen[proxy_name] then
				seen[proxy_name] = true
				policies[#policies + 1] = {
					name = proxy_name,
					label = proxy_name,
					type = "proxy"
				}
			end
		end
	end

	table.sort(policies, function(a, b)
		return tostring(a.label or a.name) < tostring(b.label or b.name)
	end)

	local target_sid = (is_valid_sid(sid) and sid) or active_sid
	luci.http.prepare_content("application/json")
	luci.http.write_json({
		active = active_sid ~= nil,
		sid = active_sid,
		clients = collect_lan_clients(),
		rules = target_sid and read_clash_client_rules(target_sid) or {},
		policies = policies
	})
end

function clash_client_rule_save()
	if not require_post_method({ success = false, error = "method_not_allowed" }) then
		return
	end

	local sid = trim(luci.http.formvalue("sid") or "")
	local c = fresh_uci()
	if not is_valid_sid(sid) or c:get("shadowsocksr", sid) ~= "servers" or c:get("shadowsocksr", sid, "type") ~= "clash" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ success = false, error = "invalid_sid" })
		return
	end

	local rows = {}
	local max_rows = tonumber(luci.http.formvalue("count") or "0") or 0

	for index = 1, math.min(max_rows, 256) do
		local prefix = string.format("rule_%d_", index)
		local ip_addr = normalize_client_ip(luci.http.formvalue(prefix .. "ip_addr"))
		local enabled = luci.http.formvalue(prefix .. "enabled") == "1" and "1" or "0"
		local remarks = sanitize_single_line(luci.http.formvalue(prefix .. "remarks"))
		local policy_group = sanitize_single_line(luci.http.formvalue(prefix .. "policy_group"))
		local client_mac = sanitize_mac(luci.http.formvalue(prefix .. "client_mac"))

		if ip_addr ~= "" and policy_group ~= "" then
			rows[#rows + 1] = {
				enabled = enabled,
				remarks = remarks,
				ip_addr = ip_addr,
				client_mac = client_mac,
				policy_group = policy_group
			}
		end
	end

	if not write_clash_client_rules_csv(sid, rows) then
		luci.http.status(500, "Internal Server Error")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ success = false, error = "write_failed" })
		return
	end

	local current_sid = c:get_first("shadowsocksr", "global", "global_server")
	local reapplied = false
	if current_sid == sid then
		luci.sys.call("/etc/init.d/shadowsocksr restart >/dev/null 2>&1 &")
		reapplied = true
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		success = true,
		count = #rows,
		reapplied = reapplied,
		rules = read_clash_client_rules(sid)
	})
end

function clash_client_rule_clear()
	if not require_post_method({ success = false, error = "method_not_allowed" }) then
		return
	end

	local sid = trim(luci.http.formvalue("sid") or "")
	local c = fresh_uci()
	if not is_valid_sid(sid) or c:get("shadowsocksr", sid) ~= "servers" or c:get("shadowsocksr", sid, "type") ~= "clash" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ success = false, error = "invalid_sid" })
		return
	end

	local csv_path = get_clash_client_rule_csv_path(sid)
	if csv_path and nixio.fs.access(csv_path) then
		nixio.fs.remove(csv_path)
	end

	local current_sid = c:get_first("shadowsocksr", "global", "global_server")
	local reapplied = false
	if current_sid == sid then
		luci.sys.call("/etc/init.d/shadowsocksr restart >/dev/null 2>&1 &")
		reapplied = true
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({
		success = true,
		reapplied = reapplied,
		rules = {}
	})
end

-- ============================================================
-- 证书
-- ============================================================
function fetch_certsha256()
	local function fetch_cert_sha256(host, port, sni, timeout, http3)
		if not is_valid_host(host) then return "" end
		port = tonumber(port) or 443
		if port <= 0 or port > 65535 then return "" end
		sni = (sni and is_valid_host(sni)) and sni or host
		timeout = tonumber(timeout) or 5
		local url_host = is_ipv6_address(host) and ("[" .. host .. "]") or host
		local connect_target = string.format("%s:%d", url_host, port)
		local cmd
		if http3 then
			local sni_url_host = is_ipv6_address(sni) and ("[" .. sni .. "]") or sni
			local h3_url = string.format("https://%s:%d", sni_url_host, port)
			local resolve_arg = ""
			if sni ~= host then
				resolve_arg = "--resolve " .. luci.util.shellquote(string.format("%s:%d:%s", sni, port, host)) .. " "
			end
			cmd = string.format(
				"timeout %d curl --http3 -k %s-w '%%{certs}' -o /dev/null %s 2>/dev/null " ..
				"| awk 'BEGIN{c=0}/BEGIN CERT/{c++} c==1{print} /END CERT/{if(c==1)exit}' " ..
				"| openssl x509 -outform der 2>/dev/null " ..
				"| sha256sum 2>/dev/null",
				timeout, resolve_arg, luci.util.shellquote(h3_url)
			)
		else
			cmd = string.format(
				"timeout %d openssl s_client -connect %s -servername %s -showcerts </dev/null 2>/dev/null " ..
				"| awk 'BEGIN{c=0}/BEGIN CERT/{c++} c==1{print} /END CERT/{if(c==1)exit}' " ..
				"| openssl x509 -outform der 2>/dev/null " ..
				"| sha256sum 2>/dev/null",
				timeout, luci.util.shellquote(connect_target), luci.util.shellquote(sni)
			)
		end
		local out = trim(luci.sys.exec(cmd))
		local fp = out:match("^([0-9a-fA-F]+)")
		if not fp or fp:lower():match("^e3b0c44298fc1c149afbf4c8996fb924") then
			return ""
		end
		return fp:upper()
	end

	local c = fresh_uci()
	local sid = trim(luci.http.formvalue("sid") or "")
	if not is_valid_sid(sid) or c:get("shadowsocksr", sid) ~= "servers" then
		luci.http.prepare_content("application/json")
		luci.http.write_json({ code = 0, msg = "Invalid server id" })
		return
	end
	local address = trim(c:get("shadowsocksr", sid, "server") or "")
	local port_raw = c:get("shadowsocksr", sid, "server_port") or ""
	local port = tonumber(port_raw) or 0
	local sni = trim(c:get("shadowsocksr", sid, "tls_host") or "")
	sni = (sni ~= "") and sni or address
	local protocol = c:get("shadowsocksr", sid, "v2ray_protocol") or ""
	local h3, timeout = false, 10
	if protocol == "hysteria2" then
		h3 = true
		timeout = 20
		if port == 0 then
			local hop = c:get("shadowsocksr", sid, "port_range") or "0"
			port = tonumber(hop:match("^%s*(%d+)")) or 0
		end
	end
	if not is_valid_host(address) or not port or port <= 0 or port > 65535 then
		luci.http.prepare_content("application/json")
		luci.http.write_json({ code = 0, msg = "Address or Port is invalid" })
		return
	end
	local data = fetch_cert_sha256(address, port, sni, timeout, h3)
	luci.http.prepare_content("application/json")
	luci.http.write_json(data ~= "" and { code = 1, data = data } or { code = 0 })
end

function fetch_certbyname()
	local function fetch_cert_byname(host, port, sni, timeout)
		if not is_valid_host(host) then return "" end
		port = tonumber(port) or 443
		if port <= 0 or port > 65535 then return "" end
		sni = (sni and is_valid_host(sni)) and sni or host
		timeout = tonumber(timeout) or 5
		local url_host = is_ipv6_address(host) and ("[" .. host .. "]") or host
		local connect_target = string.format("%s:%d", url_host, port)

		local cmd = string.format(
			"timeout %d openssl s_client -connect %s -servername %s -showcerts </dev/null 2>/dev/null " ..
			"| openssl x509 -noout -subject 2>/dev/null " ..
			"| awk '{if(match($0,/CN[[:space:]]*=[[:space:]]*[^,\\/]+/)){s=substr($0,RSTART,RLENGTH);sub(/^CN[[:space:]]*=[[:space:]]*/,\"\",s);print s}else{sub(/^.*=[[:space:]]*/,\"\");sub(/,.*$/,\"\");print}}'",
			timeout, luci.util.shellquote(connect_target), luci.util.shellquote(sni)
		)

		local out = trim(luci.sys.exec(cmd))
		if out == "" then
			return ""
		end
		return out
	end

	local c = fresh_uci()
	local sid = trim(luci.http.formvalue("sid") or "")
	if not is_valid_sid(sid) or c:get("shadowsocksr", sid) ~= "servers" then
		luci.http.prepare_content("application/json")
		luci.http.write_json({ code = 0, msg = "Invalid server id" })
		return
	end
	local address = trim(c:get("shadowsocksr", sid, "server") or "")
	local port_raw = c:get("shadowsocksr", sid, "server_port") or ""
	local port = tonumber(port_raw) or 0
	local sni = trim(c:get("shadowsocksr", sid, "tls_host") or "")
	sni = (sni ~= "") and sni or address
	if not is_valid_host(address) or not port or port <= 0 or port > 65535 then
		luci.http.prepare_content("application/json")
		luci.http.write_json({ code = 0, msg = "Address or Port is invalid" })
		return
	end
	local data = fetch_cert_byname(address, port, sni, 5)
	luci.http.prepare_content("application/json")
	luci.http.write_json(data ~= "" and { code = 1, data = data } or { code = 0 })
end

-- ============================================================
-- Ping / 探测
-- ============================================================
local function encode_dns_query(id, domain, qtype)
	local parts = {
		string.char(math.floor(id / 256) % 256, id % 256),
		string.char(0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	}
	for label in domain:gmatch("[^%.]+") do
		if #label == 0 or #label > 63 then
			return nil
		end
		parts[#parts + 1] = string.char(#label) .. label
	end
	parts[#parts + 1] = string.char(0, 0, qtype, 0, 1)
	return table.concat(parts)
end

local function skip_dns_name(pkt, pos)
	local len = #pkt
	local jumps = 0
	while pos <= len and jumps < 20 do
		local b = pkt:byte(pos)
		if b == 0 then
			return pos + 1
		end
		if b >= 192 then
			return pos + 2
		end
		pos = pos + 1 + b
		jumps = jumps + 1
	end
	return len + 1
end

local function parse_dns_answers(pkt)
	if not pkt or #pkt < 12 then
		return nil, {}
	end
	local id = pkt:byte(1) * 256 + pkt:byte(2)
	local qdcount = pkt:byte(5) * 256 + pkt:byte(6)
	local ancount = pkt:byte(7) * 256 + pkt:byte(8)
	local pos = 13
	for _ = 1, qdcount do
		pos = skip_dns_name(pkt, pos) + 4
	end
	local addrs = {}
	for _ = 1, ancount do
		if pos > #pkt then break end
		pos = skip_dns_name(pkt, pos)
		if pos + 9 > #pkt then break end
		local rtype = pkt:byte(pos) * 256 + pkt:byte(pos + 1)
		local rdlen = pkt:byte(pos + 8) * 256 + pkt:byte(pos + 9)
		pos = pos + 10
		if pos + rdlen - 1 > #pkt then break end
		if rtype == 1 and rdlen == 4 then
			local ip = string.format("%d.%d.%d.%d", pkt:byte(pos), pkt:byte(pos + 1), pkt:byte(pos + 2), pkt:byte(pos + 3))
			addrs[#addrs + 1] = { family = "inet", address = ip }
		elseif rtype == 28 and rdlen == 16 then
			local hex = {}
			for k = 0, 14, 2 do
				hex[#hex + 1] = string.format("%x", pkt:byte(pos + k) * 256 + pkt:byte(pos + k + 1))
			end
			addrs[#addrs + 1] = { family = "inet6", address = table.concat(hex, ":") }
		end
		pos = pos + rdlen
	end
	return id, addrs
end

local function dedup_and_order_addrs(list)
	local inet_list, inet6_list = {}, {}
	local seen = {}
	for _, a in ipairs(list or {}) do
		if a and a.address and a.family then
			local key = a.family .. "|" .. a.address
			if not seen[key] then
				seen[key] = true
				if a.family == "inet" then
					inet_list[#inet_list + 1] = a
				elseif a.family == "inet6" then
					inet6_list[#inet6_list + 1] = a
				end
			end
		end
	end
	local ordered = {}
	if inet_list[1] then ordered[#ordered + 1] = inet_list[1] end
	if inet6_list[1] then ordered[#ordered + 1] = inet6_list[1] end
	return ordered
end

local function get_upstream_dns_servers()
	local v4, v6 = {}, {}
	local seen = {}
	local files = {
		"/tmp/resolv.conf.d/resolv.conf.auto",
		"/tmp/resolv.conf.auto"
	}

	for _, path in ipairs(files) do
		local raw = nixio.fs.readfile(path)
		if raw and raw ~= "" then
			for line in tostring(raw):gmatch("[^\r\n]+") do
				local ns = line:match("^%s*nameserver%s+([%x%.%:]+)")
				if ns and not seen[ns] then
					local is_loopback = ns:match("^127%.") ~= nil or ns == "::1" or ns == "0.0.0.0"
					if not is_loopback and not is_fake_ip(ns) then
						if datatypes.ip4addr(ns) then
							seen[ns] = true
							v4[#v4 + 1] = ns
						elseif is_ipv6_address(ns) then
							seen[ns] = true
							v6[#v6 + 1] = ns
						end
					end
				end
			end
		end
		if #v4 > 0 or #v6 > 0 then
			break
		end
	end

	local list = {}
	for _, ip in ipairs(v4) do list[#list + 1] = ip end
	for _, ip in ipairs(v6) do list[#list + 1] = ip end
	if #list == 0 then
		list = { "223.5.5.5", "119.29.29.29" }
	end
	return list
end

local function query_dns_server_batch(pending_hosts, dns_server, dns_port, timeout_ms, results)
	if #pending_hosts == 0 or not dns_server or dns_server == "" then
		return
	end
	local family = is_ipv6_address(dns_server) and "inet6" or "inet"
	local sock = nixio.socket(family, "dgram")
	if not sock then
		return
	end
	sock:setblocking(false)
	if sock:connect(dns_server, dns_port or 53) then
		local queries = {}
		local qid = (nixio.getpid() * 31 + math.floor((os.time() % 1000) * 17)) % 50000 + 1000
		local sent_s, sent_u = nixio.gettimeofday()
		for _, h in ipairs(pending_hosts) do
			for _, qtype in ipairs({ 1, 28 }) do
				qid = (qid % 60000) + 1
				local pkt = encode_dns_query(qid, h, qtype)
				if pkt then
					queries[qid] = { host = h, pkt = pkt, done = false, retried = false }
					sock:send(pkt)
				end
			end
		end

		local remaining = 0
		for _ in pairs(queries) do remaining = remaining + 1 end
		local ds, du = nixio.gettimeofday()
		ds = ds + math.floor(timeout_ms / 1000)
		du = du + (timeout_ms % 1000) * 1000
		local pfd = { { fd = sock, events = nixio.poll_flags("in") } }

		while remaining > 0 do
			local ns, nu = nixio.gettimeofday()
			local rem = math.floor((ds - ns) * 1000 + (du - nu) / 1000)
			if rem <= 0 then break end
			if ((ns - sent_s) * 1000 + (nu - sent_u) / 1000) >= 600 then
				for _, q in pairs(queries) do
					if not q.done and not q.retried then
						q.retried = true
						sock:send(q.pkt)
					end
				end
			end
			local r = nixio.poll(pfd, math.min(rem, 100))
			if r and r > 0 then
				while true do
					local pkt = sock:recv(2048)
					if not pkt or #pkt == 0 then break end
					local id, addrs = parse_dns_answers(pkt)
					if id and queries[id] and not queries[id].done then
						queries[id].done = true
						remaining = remaining - 1
						local list = results[queries[id].host]
						for _, a in ipairs(addrs) do
							if not is_fake_ip(a.address, a.family) then
								list[#list + 1] = a
							end
						end
					end
				end
			end
		end
	end
	sock:close()
end

local function is_fake_ip_mode_active(c)
	c = c or fresh_uci()
	local enable_fake_ip = trim(c:get_first("shadowsocksr", "server_subscribe", "enable_fake_ip") or "0")
	local pdnsd_mode = trim(c:get_first("shadowsocksr", "global", "pdnsd_enable") or "0")
	return enable_fake_ip == "1" and pdnsd_mode == "7"
end

local function resolve_hosts_batch(hosts, timeout_ms, c)
	timeout_ms = timeout_ms or 1500
	local results = {}
	local pending_hosts = {}
	for _, h in ipairs(hosts) do
		if h and h ~= "" and not results[h] then
			if datatypes.ip4addr(h) then
				results[h] = { { family = "inet", address = h } }
			elseif is_ipv6_address(h) then
				results[h] = { { family = "inet6", address = h } }
			else
				results[h] = {}
				pending_hosts[#pending_hosts + 1] = h
			end
		end
	end
	if #pending_hosts == 0 then
		return results
	end

	local fake_ip_active = is_fake_ip_mode_active(c)

	if not fake_ip_active then
		query_dns_server_batch(pending_hosts, "127.0.0.1", 53, timeout_ms, results)
	end

	-- Fake-IP 模式下直接走真实 WAN 上游 DNS；非 Fake-IP 模式下若 127.0.0.1:53 仅返回 Fake-IP 或未命中，同样回退真实上游 DNS
	local unresolved = {}
	for _, h in ipairs(pending_hosts) do
		if #results[h] == 0 then
			unresolved[#unresolved + 1] = h
		end
	end
	if #unresolved > 0 then
		local upstreams = get_upstream_dns_servers()
		for idx, ns in ipairs(upstreams) do
			if idx > 2 then break end
			local budget = (idx == 1) and timeout_ms or math.min(timeout_ms, 800)
			query_dns_server_batch(unresolved, ns, 53, budget, results)
			local next_unresolved = {}
			for _, h in ipairs(unresolved) do
				if #results[h] == 0 then
					next_unresolved[#next_unresolved + 1] = h
				end
			end
			unresolved = next_unresolved
			if #unresolved == 0 then
				break
			end
		end
	end

	-- 对 UDP DNS 仍未命中的域名回退 nixio.getaddrinfo（兼容 /etc/hosts，同时过滤 Fake-IP）
	for _, h in ipairs(pending_hosts) do
		if #results[h] == 0 then
			local infos = nixio.getaddrinfo(h)
			if type(infos) == "table" then
				for _, inf in ipairs(infos) do
					if inf.address and (inf.family == "inet" or inf.family == "inet6")
						and not is_fake_ip(inf.address, inf.family) then
						results[h][#results[h] + 1] = { family = inf.family, address = inf.address }
					end
				end
			end
		end
		results[h] = dedup_and_order_addrs(results[h])
	end

	return results
end

local function probe_icmp_fallback(addr, family)
	if not addr or addr == "" then
		return false, 0
	end
	local flag = (family == "inet6") and "-6" or "-4"
	local cmd = string.format("ping %s -c 1 -W 1 %s 2>/dev/null", flag, luci.util.shellquote(addr))
	local raw = luci.sys.exec(cmd) or ""
	local ms = raw:match("time=([0-9.]+)")
	if ms then
		local val = normalize_ping_ms(tonumber(ms)) or 1
		return true, val
	end
	return false, 0
end

local function probe_nodes_batch(raw_items)
	local c = fresh_uci()
	local results = {}
	local jobs = {}
	local host_list = {}

	for i, item in ipairs(raw_items or {}) do
		local sid = trim(item.sid or "")
		local domain = trim(item.domain or "")
		local port = tonumber(item.port or 0) or 0
		local ntype = trim(item.type or ""):lower()
		local proto = trim(item.proto or ""):lower()
		local has_obfs = false

		if sid ~= "" and is_valid_sid(sid) and c:get("shadowsocksr", sid) == "servers" then
			domain = trim(c:get("shadowsocksr", sid, "server") or domain)
			port = tonumber(c:get("shadowsocksr", sid, "server_port") or port or 0) or 0
			ntype = trim(c:get("shadowsocksr", sid, "type") or ntype):lower()
			proto = trim(c:get("shadowsocksr", sid, "v2ray_protocol") or proto):lower()
			local flag_obfs = trim(c:get("shadowsocksr", sid, "flag_obfs") or "")
			local obfs_type = trim(c:get("shadowsocksr", sid, "obfs_type") or "")
			has_obfs = (flag_obfs == "1" and obfs_type ~= "" and obfs_type ~= "none")
		end

		local res = {
			index = item.index,
			sid = sid,
			socket = false,
			ping = 0
		}
		results[i] = res

		if domain ~= "" and is_valid_host(domain) and port > 0 and port <= 65535 and ntype ~= "clash" then
			local is_quic = (proto:find("hysteria2", 1, true) or ntype:find("hysteria2", 1, true) or proto:find("tuic", 1, true) or ntype:find("tuic", 1, true)) ~= nil
			jobs[#jobs + 1] = {
				res = res,
				sid = sid,
				domain = domain,
				port = port,
				ntype = ntype,
				proto = proto,
				is_quic = is_quic,
				has_obfs = has_obfs
			}
			host_list[#host_list + 1] = domain
		end
	end

	if #jobs == 0 then
		return results
	end

	local dns_map = resolve_hosts_batch(host_list, 1500, c)

	-- 非 gfw 模式下临时放行待测真实 IPv4（严禁放行 Fake-IP，且尊重已有 CIDR/区间，避免拆分白名单网段）
	local run_mode = trim(c:get_first("shadowsocksr", "global", "run_mode") or "gfw")
	local use_nft = use_fw4_backend()
	local added_bypass_ips = {}
	if run_mode ~= "gfw" then
		local out = use_nft and (luci.sys.exec("nft list set inet ss_spec whitelist 2>/dev/null") or "")
			or (luci.sys.exec("ipset list whitelist 2>/dev/null") or "")
		local existing_intervals = parse_whitelist_intervals(out)
		local seen_ip = {}
		for _, j in ipairs(jobs) do
			for _, a in ipairs(dns_map[j.domain] or {}) do
				if a.family == "inet"
					and datatypes.ip4addr(a.address)
					and not is_fake_ip(a.address, a.family)
					and not seen_ip[a.address]
					and not is_ip_in_intervals(a.address, existing_intervals) then
					seen_ip[a.address] = true
					if use_nft then
						if luci.sys.call("nft add element inet ss_spec whitelist { " .. a.address .. " } 2>/dev/null") == 0 then
							added_bypass_ips[#added_bypass_ips + 1] = a.address
						end
					else
						if luci.sys.call("ipset add whitelist " .. a.address .. " -exist 2>/dev/null") == 0 then
							added_bypass_ips[#added_bypass_ips + 1] = a.address
						end
					end
				end
			end
		end
	end

	-- RFC 9000 QUIC Version Negotiation 触发包（greased version 0x0a0a0a0a，补齐至 1200 字节）
	local quic_hdr = string.char(0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x08, 9, 10, 11, 12, 13, 14, 15, 16)
	local quic_pkt = quic_hdr .. string.rep(string.char(0), 1200 - #quic_hdr)

	local function open_probe_socket(state)
		if state.sock then
			state.sock:close()
			state.sock = nil
		end
		state.addr_idx = state.addr_idx + 1
		local target = state.addrs[state.addr_idx]
		if not target then
			state.done = true
			return false
		end
		local sock = nixio.socket(target.family, state.job.is_quic and "dgram" or "stream")
		if not sock then
			return open_probe_socket(state)
		end
		sock:setblocking(false)
		local s1, u1 = nixio.gettimeofday()
		local ok = sock:connect(target.address, state.job.port)
		if state.job.is_quic then
			if not ok then
				sock:close()
				return open_probe_socket(state)
			end
			sock:send(quic_pkt)
		end
		state.sock = sock
		state.target = target
		state.s1, state.u1 = s1, u1
		state.retry_count = 0
		return true
	end

	local active = {}
	for _, j in ipairs(jobs) do
		local addrs = dns_map[j.domain]
		if addrs and #addrs > 0 then
			local st = {
				job = j,
				addrs = addrs,
				addr_idx = 0,
				sock = nil,
				target = nil,
				s1 = 0,
				u1 = 0,
				retry_count = 0,
				refused = false,
				done = false
			}
			if open_probe_socket(st) then
				active[#active + 1] = st
			end
		end
	end

	local timeout_ms = 2400
	local ds, du = nixio.gettimeofday()
	ds = ds + math.floor(timeout_ms / 1000)
	du = du + (timeout_ms % 1000) * 1000

	while true do
		local pollfds, map = {}, {}
		local ns, nu = nixio.gettimeofday()
		for _, st in ipairs(active) do
			if not st.done and st.sock then
				if st.job.is_quic and st.retry_count < 2 then
					local elapsed = (ns - st.s1) * 1000 + (nu - st.u1) / 1000
					if elapsed >= 650 then
						st.retry_count = st.retry_count + 1
						st.s1, st.u1 = ns, nu
						st.sock:send(quic_pkt)
					end
				end
				local ev = st.job.is_quic and nixio.poll_flags("in", "err") or nixio.poll_flags("out", "err")
				pollfds[#pollfds + 1] = { fd = st.sock, events = ev }
				map[#map + 1] = st
			end
		end
		if #pollfds == 0 then break end
		local rem = math.floor((ds - ns) * 1000 + (du - nu) / 1000)
		if rem <= 0 then break end
		local r = nixio.poll(pollfds, math.min(rem, 100))
		local es, eu = nixio.gettimeofday()
		if r and r > 0 then
			for idx, pfd in ipairs(pollfds) do
				if pfd.revents and pfd.revents ~= 0 then
					local st = map[idx]
					local rtt = math.floor(((es - st.s1) * 1000 + (eu - st.u1) / 1000) + 0.5)
					if rtt < 1 then rtt = 1 end
					if st.job.is_quic then
						local data, code, msg = st.sock:recv(2048)
						if data and #data > 0 then
							st.job.res.socket = true
							st.job.res.ping = rtt
							st.done = true
							st.sock:close()
							st.sock = nil
						else
							if msg and tostring(msg):lower():find("refused", 1, true) then
								st.refused = true
							end
							open_probe_socket(st)
						end
					else
						local so_err = st.sock:getopt("socket", "error")
						if so_err == 0 then
							st.job.res.socket = true
							st.job.res.ping = rtt
							st.done = true
							st.sock:close()
							st.sock = nil
						else
							open_probe_socket(st)
						end
					end
				end
			end
		end
	end

	for _, st in ipairs(active) do
		if st.sock then
			st.sock:close()
			st.sock = nil
		end
		-- Hysteria2 启用 Salamander/Gecko 混淆时服务端会丢弃未混淆 QUIC 包，未收到 Port Unreachable 时回退 ICMP
		if not st.job.res.socket and st.job.is_quic and st.job.has_obfs and not st.refused and st.target then
			local ok, ms = probe_icmp_fallback(st.target.address, st.target.family)
			if ok then
				st.job.res.socket = true
				st.job.res.ping = ms
			end
		end
	end

	if #added_bypass_ips > 0 then
		for _, ip in ipairs(added_bypass_ips) do
			if use_nft then
				luci.sys.call("nft delete element inet ss_spec whitelist { " .. ip .. " } 2>/dev/null")
			else
				luci.sys.call("ipset del whitelist " .. ip .. " 2>/dev/null")
			end
		end
	end

	local cache_batch = {}
	local now_ts = os.time()
	for _, j in ipairs(jobs) do
		if j.sid and j.sid ~= "" then
			cache_batch[j.sid] = {
				server = j.domain or "",
				port = j.port or 0,
				type = j.ntype or "",
				proto = j.proto or "",
				socket = j.res.socket and true or false,
				ping = tonumber(j.res.ping) or 0,
				time = now_ts
			}
		end
	end
	save_detect_cache_batch(cache_batch)

	return results
end

function act_ping()
	local item = {
		index = luci.http.formvalue("index"),
		sid = luci.http.formvalue("sid"),
		domain = luci.http.formvalue("domain"),
		port = luci.http.formvalue("port"),
		transport = luci.http.formvalue("transport"),
		wsPath = luci.http.formvalue("wsPath"),
		host = luci.http.formvalue("host"),
		tlsHost = luci.http.formvalue("tlsHost"),
		tls = luci.http.formvalue("tls"),
		type = luci.http.formvalue("type"),
		proto = luci.http.formvalue("proto"),
		reality = luci.http.formvalue("reality")
	}
	local list = probe_nodes_batch({ item })
	local e = list[1] or { index = item.index, socket = false, ping = 0 }
	luci.http.prepare_content("application/json")
	luci.http.write_json(e)
end

function act_ping_batch()
	local raw = luci.http.formvalue("items") or ""
	local parsed = json.parse(raw)
	if type(parsed) ~= "table" then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ results = {}, error = "invalid_items" })
		return
	end
	local bounded = {}
	local max_batch = 20
	for i = 1, math.min(#parsed, max_batch) do
		if type(parsed[i]) == "table" then
			bounded[#bounded + 1] = parsed[i]
		end
	end
	local results = probe_nodes_batch(bounded)
	luci.http.prepare_content("application/json")
	luci.http.write_json({ results = results })
end

function check_status()
	local e = {}
	local target = luci.http.formvalue("set") or ""
	if target == "google" then
		local code = luci.sys.exec("curl -m 5 -s -o /dev/null -w '%{http_code}' https://www.google.com/generate_204")
		e.ret = code == "204" and 0 or 1
	elseif target == "baidu" then
		e.ret = luci.sys.call("curl -m 3 -s -o /dev/null http://www.baidu.com")
	else
		e.ret = 1
	end
	luci.http.prepare_content("application/json")
	luci.http.write_json(e)
end

function refresh_data()
	local set = trim(luci.http.formvalue("set") or "")
	local allowed_sets = {
		ip6_data = true,
		gfw_data = true,
		ip_data = true,
		apple_data = true,
		ad_data = true
	}
	if not allowed_sets[set] then
		luci.http.status(400, "Bad Request")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ ret = -1, error = "invalid_set" })
		return
	end
	local output = luci.sys.exec("/usr/bin/lua /usr/share/shadowsocksr/update.lua " .. set .. " 2>/dev/null") or ""
	local ret = tonumber(output:match("ret=([%-0-9]+)")) or -1
	local retcount = tonumber(output:match("retcount=([0-9%.]+)"))
	luci.http.prepare_content("application/json")
	luci.http.write_json({ ret = ret, retcount = retcount })
end

function check_port()
	local retstring = "<br /><br />"
	local c = fresh_uci()
	local entries = {}
	local probe_items = {}

	c:foreach("shadowsocksr", "servers", function(s)
		local server_name = ""
		if s.alias and s.alias ~= "" then
			server_name = s.alias
		elseif s.server and s.server_port then
			server_name = tostring(s.server) .. ":" .. tostring(s.server_port)
		else
			server_name = s[".name"] or "unknown"
		end
		local entry = {
			safe_name = xml.pcdata(server_name),
			is_clash = (s.type == "clash"),
			sid = s[".name"] or "",
			result = nil
		}
		entries[#entries + 1] = entry
		if not entry.is_clash then
			probe_items[#probe_items + 1] = {
				entry = entry,
				item = {
					index = #probe_items + 1,
					sid = entry.sid,
					domain = s.server or "",
					port = s.server_port or "",
					type = s.type or "",
					proto = s.v2ray_protocol or ""
				}
			}
		end
	end)

	local chunk_size = 15
	for i = 1, #probe_items, chunk_size do
		local batch = {}
		local refs = {}
		for j = i, math.min(i + chunk_size - 1, #probe_items) do
			batch[#batch + 1] = probe_items[j].item
			refs[#refs + 1] = probe_items[j].entry
		end
		local res_list = probe_nodes_batch(batch)
		for k, ref in ipairs(refs) do
			ref.result = res_list[k]
		end
	end

	for _, entry in ipairs(entries) do
		if entry.is_clash then
			retstring = retstring .. string.format("<font><b style='color:gray'>[%s] Clash panel node.</b></font><br />", entry.safe_name)
		elseif entry.result and entry.result.socket then
			retstring = retstring .. string.format("<font><b style='color:green'>[%s] OK.</b></font><br />", entry.safe_name)
		else
			retstring = retstring .. string.format("<font><b style='color:red'>[%s] Error.</b></font><br />", entry.safe_name)
		end
	end

	luci.http.prepare_content("application/json")
	luci.http.write_json({ret = retstring})
end

-- ============================================================
-- 重启 / 重置 / 删除
-- ============================================================
function act_reset()
	luci.sys.call("/etc/init.d/shadowsocksr reset >/dev/null 2>&1")
	luci.http.redirect(luci.dispatcher.build_url("admin", "services", "shadowsocksr"))
end

function act_restart()
	luci.sys.call("/etc/init.d/shadowsocksr restart > /dev/null 2>&1 &")
	luci.http.redirect(luci.dispatcher.build_url("admin", "services", "shadowsocksr"))
end

function act_delete()
	luci.sys.call("/etc/init.d/shadowsocksr restart > /dev/null 2>&1 &")
	luci.http.redirect(luci.dispatcher.build_url("admin", "services", "shadowsocksr", "servers"))
end

function get_log()
	luci.http.prepare_content("text/plain; charset=utf-8")
	luci.http.write(read_log_tail(131072))
end

function clear_log()
	nixio.fs.mkdirr("/var/log")
	nixio.fs.writefile("/var/log/ssrplus.log", "")
	luci.http.prepare_content("application/json")
	luci.http.write_json({ ret = 1 })
end

-- ============================================================
-- 备份
-- ============================================================
function create_backup()
	local date = os.date("%Y-%m-%d-%H-%M-%S")
	local filename = "shadowsocksr-" .. date .. "-backup.tar.gz"
	local tar_file = string.format("/tmp/shadowsocksr-%s-%d-backup.tar.gz", date, nixio.getpid())
	nixio.fs.remove(tar_file)

	local targets = {}
	if nixio.fs.access("/etc/config/shadowsocksr") then
		table.insert(targets, "/etc/config/shadowsocksr")
	end
	if nixio.fs.access("/etc/ssrplus") then
		table.insert(targets, "/etc/ssrplus")
	end

	local cmd = "tar -czf " .. luci.util.shellquote(tar_file) .. " " .. table.concat(targets, " ") .. " >/dev/null 2>&1"
	local rc = (#targets > 0) and luci.sys.call(cmd) or 1
	local data = (rc == 0) and nixio.fs.readfile(tar_file) or nil
	nixio.fs.remove(tar_file)

	if not data then
		luci.http.status(500, "Internal Server Error")
		luci.http.prepare_content("application/json")
		luci.http.write_json({ error = "backup_failed" })
		return
	end

	luci.http.header("Content-Disposition", "attachment; filename=" .. filename)
	luci.http.header("X-Backup-Filename", filename)
	luci.http.prepare_content("application/octet-stream")
	luci.http.write(data)
end
