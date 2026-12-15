#!/usr/bin/lua

require "nixio"
require "nixio.fs"
require "luci.model.uci"

local command_cache = {}
local ech_cache = {}
local cached_fastest_dns = nil

local ok_lyaml, lyaml = pcall(require, "lyaml")
if not ok_lyaml then
	io.stderr:write("lyaml_not_found\n")
	os.exit(2)
end

local uci = require "luci.model.uci".cursor()
local ok_jsonc, jsonc = pcall(require, "luci.jsonc")

local dns_mode = uci:get_first("shadowsocksr", "global", "pdnsd_enable", "0")
if dns_mode == nil or dns_mode == "" then
	dns_mode = "0"
end

local enable_fake_ip = uci:get_first("shadowsocksr", "server_subscribe", "enable_fake_ip", "")
if enable_fake_ip == nil or enable_fake_ip == "" then
	enable_fake_ip = "0"
end

-- ==================== 基础工具函数 ====================

local function read_file(path)
	local data = nixio.fs.readfile(path)
	if not data or data == "" then
		return nil
	end
	return data
end

local function write_file(path, data)
	return nixio.fs.writefile(path, data)
end

local function load_yaml(path)
	local raw = read_file(path)
	if not raw then
		return nil, "read_failed"
	end

	local ok, parsed = pcall(lyaml.load, raw)
	if not ok or type(parsed) ~= "table" then
		return nil, "parse_failed"
	end

	return parsed
end

local function quote_nameserver_policy_keys(rendered)
	rendered = rendered:gsub("[^\n]+", function(line)
		local indent = line:match("^(%s*)geosite:geolocation%-!cn:%s*$")
		if indent then
			return indent .. '"geosite:geolocation-!cn":'
		end

		indent = line:match("^(%s*)geosite:cn,private,apple:%s*$")
		if indent then
			return indent .. '"geosite:cn,private,apple":'
		end

		return line
	end)

	return rendered
end

local function dump_yaml(path, data)
	local ok, rendered = pcall(lyaml.dump, { data })
	if not ok or not rendered then
		return nil, "dump_failed"
	end

	rendered = quote_nameserver_policy_keys(rendered)

	local written, err = write_file(path, rendered)
	if not written then
		return nil, err or "write_failed"
	end
	return true
end

local function split_filter_words(text)
	local items = {}
	for part in tostring(text or ""):gmatch("[^/]+") do
		if part ~= "" then
			items[#items + 1] = part
		end
	end
	return items
end

local function trim(value)
	return tostring(value or ""):gsub("^%s+", ""):gsub("%s+$", "")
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
	local rows = {}
	sid = trim(sid)
	if sid == "" then
		return rows
	end

	local csv_path = string.format("/etc/ssrplus/clash/%s.csv", sid)
	local raw = read_file(csv_path)
	if not raw or raw == "" then
		return rows
	end

	local first = true
	for line in tostring(raw):gsub("\r", ""):gmatch("[^\n]+") do
		local text = trim(line)
		if text ~= "" then
			if first and text:lower() == "enabled,client,policy,remarks,client_mac" then
				first = false
			else
				local cols = parse_csv_line(line)
				if #cols >= 4 then
					rows[#rows + 1] = {
						enabled = cols[1],
						ip_addr = trim(cols[2] or ""),
						policy_group = trim(cols[3] or ""),
						remarks = trim(cols[4] or ""),
						client_mac = trim(cols[5] or "")
					}
				end
			end
		end
	end

	return rows
end

local function has_proxy_sections(doc)
	return type(doc.proxies) == "table" or type(doc["proxy-providers"]) == "table"
end

-- ==================== 强制开启 UDP ====================

local function force_udp_true(doc)
	if type(doc) ~= "table" then
		return 0
	end

	local count = 0
	for _, proxy in ipairs(doc.proxies or {}) do
		if type(proxy) == "table" then
			if proxy.udp == nil then
				proxy.udp = true
				count = count + 1
			end
		end
	end
	return count
end

local function validate(path)
	local doc = load_yaml(path)
	if not doc then
		return false
	end
	return has_proxy_sections(doc)
end

local function filter(path, filter_words)
	local doc, err = load_yaml(path)
	if not doc then
		io.stderr:write(err or "parse_failed", "\n")
		return false
	end

	local words = split_filter_words(filter_words)
	if #words == 0 then
		force_udp_true(doc)
		dump_yaml(path, doc)
		io.stdout:write("0\n")
		return true
	end

	local removed = {}
	local proxies = {}
	for _, proxy in ipairs(doc.proxies or {}) do
		local name = tostring(proxy.name or "")
		local matched = false
		for _, word in ipairs(words) do
			if name:find(word, 1, true) then
				matched = true
				removed[name] = true
				break
			end
		end
		if not matched then
			proxies[#proxies + 1] = proxy
		end
	end
	doc.proxies = proxies

	force_udp_true(doc)

	for _, group in ipairs(doc["proxy-groups"] or {}) do
		if type(group.proxies) == "table" then
			local kept = {}
			for _, name in ipairs(group.proxies) do
				if not removed[tostring(name)] then
					kept[#kept + 1] = name
				end
			end
			group.proxies = kept
		end
	end

	local count = 0
	for _ in pairs(removed) do
		count = count + 1
	end

	dump_yaml(path, doc)
	io.stdout:write(tostring(count), "\n")
	return true
end

local function clone_table(src)
	if type(src) ~= "table" then
		return nil
	end

	local dst = {}

	for k, v in pairs(src) do
		if type(v) == "table" then
			dst[k] = clone_table(v)
		else
			dst[k] = v
		end
	end

	return dst
end

local function deep_merge(dst, src)
	if type(dst) ~= "table" or type(src) ~= "table" then
		return src
	end

	for k, v in pairs(src) do
		if type(v) == "table" and type(dst[k]) == "table" then
			dst[k] = deep_merge(dst[k], v)
		else
			dst[k] = v
		end
	end

	return dst
end

local function strip_runtime_conflicts(doc)
	doc.tun = nil
	doc.listeners = nil
	doc["redir-port"] = nil
	doc["tproxy-port"] = nil
	doc["socks-port"] = nil
	doc["mixed-port"] = nil
	doc.port = nil
	doc["external-controller"] = nil
	doc.secret = nil
	doc.authentication = nil
	doc["allow-lan"] = nil
	if type(doc.dns) == "table" then
		doc.dns.listen = nil
		doc.dns["fake-ip-range"] = nil
		doc.dns["fake-ip-range6"] = nil
		doc.dns["fake-ip-filter"] = nil
	end
end

-- ==================== Sniffer 配置 ====================

local function apply_sniffer_config(doc, enable_fake_ip)
	if type(doc) ~= "table" then return end

	local sniffer_config = {
		enable = true,
		["override-destination"] = true,
		sniff = {
			HTTP = {
				ports = { 80, 2052, 2082, 2086, 2095, "8080-8880" },
				["override-destination"] = true
			},
			TLS = {
				ports = { 443, 2053, 2083, 2087, 2096, 8443 }
			},
			QUIC = {
				ports = { 443, 8443 }
			}
		},
		["skip-domain"] = { "Mijia Cloud", "dlg.io.mi.com" },
		["force-domain"] = { "+.v2ex.com" },
		["force-dns-mapping"] = true,
		["parse-pure-ip"] = true
	}

	if type(doc.sniffer) ~= "table" then
		if doc.sniffer == false then
			sniffer_config.enable = false
		end
		doc.sniffer = sniffer_config
	else
		if doc.sniffer.enable == nil then
			doc.sniffer.enable = true
		end
		if doc.sniffer["override-destination"] == nil then
			doc.sniffer["override-destination"] = true
		end
		if type(doc.sniffer.sniff) ~= "table" then
			doc.sniffer.sniff = sniffer_config.sniff
		end
		if type(doc.sniffer["skip-domain"]) ~= "table" then
			doc.sniffer["skip-domain"] = sniffer_config["skip-domain"]
		end
		if type(doc.sniffer["force-domain"]) ~= "table" then
			doc.sniffer["force-domain"] = sniffer_config["force-domain"]
		end
		if doc.sniffer["force-dns-mapping"] == nil then
			doc.sniffer["force-dns-mapping"] = true
		end
		if doc.sniffer["parse-pure-ip"] == nil then
			doc.sniffer["parse-pure-ip"] = true
		end
	end
end

local function group_requires_candidates(group)
	local gtype = tostring(group and group.type or ""):lower()
	return gtype == "select"
		or gtype == "fallback"
		or gtype == "load-balance"
		or gtype == "url-test"
		or gtype == "relay"
end

local function has_nonempty_sequence(value)
	return type(value) == "table" and next(value) ~= nil
end

local function fill_empty_proxy_groups(doc)
	local changed = 0
	for _, group in ipairs(doc["proxy-groups"] or {}) do
		if type(group) == "table"
			and group_requires_candidates(group)
			and not has_nonempty_sequence(group.proxies)
			and not has_nonempty_sequence(group.use)
		then
			group.proxies = { "DIRECT" }
			changed = changed + 1
		end
	end
	return changed
end

local function strip_incompatible_script_rules(doc)
	local kept = {}
	local removed = 0
	local has_script_rule = false

	for _, rule in ipairs(doc.rules or {}) do
		local text = tostring(rule or "")
		if text:match("^SCRIPT,") then
			removed = removed + 1
		else
			kept[#kept + 1] = rule
			if text:match("^SCRIPT,") then
				has_script_rule = true
			end
		end
	end

	if removed > 0 then
		doc.rules = kept
	end

	if not has_script_rule then
		doc.script = nil
	end

	return removed
end

-- ==================== 规则合并 ====================

local function resolve_default_match_target(doc)
	if type(doc) == "table" and type(doc["proxy-groups"]) == "table" then
		local first_select = nil
		local first_group = nil
		for _, group in ipairs(doc["proxy-groups"]) do
			if type(group) == "table" and type(group.name) == "string" and group.name ~= "" then
				if group.name == "PROXY" then
					return "PROXY"
				end
				if not first_group then
					first_group = group.name
				end
				if not first_select and tostring(group.type or ""):lower() == "select" then
					first_select = group.name
				end
			end
		end
		if first_select then
			return first_select
		end
		if first_group then
			return first_group
		end
	end
	return "DIRECT"
end

local function merge_rules_with_direct(existing_rules, doc)
	local new_rules = {}
	local existing_set = {}
	local match_rule = nil

	if type(existing_rules) == "table" then
		for _, rule in ipairs(existing_rules) do
			if type(rule) == "string" then
				local clean_rule = rule:match("^%s*(.-)%s*$") or rule

				if clean_rule:upper():find("^MATCH,") then
					if not match_rule then
						match_rule = clean_rule
					end
				else
					if not existing_set[clean_rule] and clean_rule ~= "" then
						table.insert(new_rules, clean_rule)
						existing_set[clean_rule] = true
					end
				end
			end
		end
	end

	table.insert(new_rules, match_rule or ("MATCH," .. resolve_default_match_target(doc)))

	return new_rules
end

-- ==================== 时间/列表工具 ====================

local function get_uptime_ms()
	local f = io.open("/proc/uptime", "r")
	if f then
		local line = f:read("*l")
		f:close()
		if line then
			local sec, frac = line:match("^(%d+)%.(%d+)")
			if sec and frac then
				frac = (frac .. "00"):sub(1, 3)
				return tonumber(sec) * 1000 + tonumber(frac)
			end
		end
	end
	return os.time() * 1000
end

local function load_list_file(file_path)
	local list = {}
	local file = io.open(file_path, "r")
	if not file then
		return nil
	end

	for line in file:lines() do
		line = line:match("^%s*(.-)%s*$")
		if line ~= "" and not line:match("^#") then
			table.insert(list, line)
		end
	end
	file:close()
	return #list > 0 and list or nil
end

-- ==================== 域名与 IP 校验辅助 ====================

-- Strict DNS domain name validation.
local function valid_dns_domain(domain)
	if type(domain) ~= "string" or domain == "" or #domain > 253 then
		return false
	end

	domain = domain:gsub("%.$", "")

	if domain == "" then
		return false
	end

	local total = 1

	for label in (domain .. "."):gmatch("(.-)%.") do
		if #label == 0 or #label > 63
			or not label:match("^[%w%-]+$")
			or label:match("^%-")
			or label:match("%-$") then
			return false
		end

		total = total + #label + 1
	end

	if total > 255 then
		return false
	end

	return true
end

-- IPv4 dotted-quad validation. Rejects leading zeros.
local function valid_ipv4(host)
	if type(host) ~= "string" then
		return false
	end

	local a, b, c, d = host:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then
		return false
	end

	for _, v in ipairs({ a, b, c, d }) do
		if #v > 1 and v:sub(1, 1) == "0" then
			return false
		end

		local n = tonumber(v)
		if not n or n > 255 then
			return false
		end
	end

	return true
end

-- IPv6 literal validation (standard hex notation, '::' compression).
-- IPv4-embedded forms (::ffff:192.0.2.1) are not accepted.
local function valid_ipv6(addr)
	if type(addr) ~= "string" or addr == "" or #addr > 39 then
		return false
	end

	if not addr:match("^[%x:]+$") or addr:find(":::", 1, true) then
		return false
	end

	if (addr:sub(1, 1) == ":" and addr:sub(1, 2) ~= "::")
		or (addr:sub(-1) == ":" and addr:sub(-2) ~= "::") then
		return false
	end

	local double_pos = addr:find("::", 1, true)
	local has_compression = double_pos ~= nil

	if has_compression then
		local _, count = addr:gsub("::", "")
		if count ~= 1 then
			return false
		end
	elseif addr:sub(1, 1) == ":" or addr:sub(-1) == ":" then
		return false
	end

	local groups = {}

	for group in addr:gmatch("[^:]+") do
		if #group > 4 then
			return false
		end

		groups[#groups + 1] = group
	end

	if has_compression then
		return #groups < 8
	end

	return #groups == 8
end

-- Parse host and port from a DNS server string.
-- Supported: 1.1.1.1, 1.1.1.1:5353, https://host/dns-query,
-- tls://host, [::1]:5353, 2001:4860:4860::8888, https://[::1]/dns-query.
local function parse_dns_server(dns_server)
	if type(dns_server) ~= "string" or dns_server == "" then
		return nil, nil
	end

	local rest = dns_server:gsub("^[a-zA-Z0-9%+%-%.]+://", "")
	rest = rest:gsub("[/%?#].*$", "")

	if rest == "" then
		return nil, nil
	end

	local host, port

	if rest:sub(1, 1) == "[" then
		host, port = rest:match("^%[([^%]]+)%]:(%d+)$")
		if not host then
			host = rest:match("^%[([^%]]+)%]$")
		end
	elseif valid_ipv6(rest) then
		host = rest
	else
		host, port = rest:match("^([^:]+):(%d+)$")
		if not host then
			host = rest:match("^([^:]+)$")
		end
	end

	if not host or host == "" then
		return nil, nil
	end

	return host, port
end

local function format_authority(host, port)
	local formatted_host = host
	if valid_ipv6(host) then
		formatted_host = "[" .. host .. "]"
	end
	if port and port ~= "" then
		return formatted_host .. ":" .. tostring(port)
	end
	return formatted_host
end

-- ==================== DNS 相关函数 ====================

local function format_dns_server(proxy)
	proxy = trim(proxy)
	if proxy == "" then
		return proxy
	end

	local scheme, rest = proxy:match("^([a-zA-Z0-9%+%-%.]+)://(.+)$")
	if scheme then
		scheme = scheme:lower()
		local target, path = rest:match("^([^/%?#]+)(.*)$")
		target = target or rest
		path = path or ""
		local host, port = parse_dns_server(target)

		if scheme == "tls" or scheme == "dot" then
			if host then
				return "tls://" .. format_authority(host, port or "853")
			end
			return "tls://" .. rest
		elseif scheme == "https" or scheme == "doh" then
			if path == "" or path == "/" then
				path = "/dns-query"
			end
			if host then
				return "https://" .. format_authority(host, port) .. path
			end
			return "https://" .. target .. path
		elseif scheme == "dohl" then
			if path == "" or path == "/" then
				path = "/dns-query"
			end
			if host then
				return "dohl://" .. format_authority(host, port) .. path
			end
			return "dohl://" .. target .. path
		elseif scheme == "quic" or scheme == "doq" or scheme == "doql" then
			if host then
				return scheme .. "://" .. format_authority(host, port or "853") .. path
			end
			return scheme .. "://" .. rest
		elseif scheme == "tcp" or scheme == "udp" then
			if host then
				return scheme .. "://" .. format_authority(host, port or "53")
			end
			return scheme .. "://" .. rest
		else
			return proxy
		end
	end

	-- Bracketed IPv6 with optional port: [2001:4860:4860::8888]:53 or [2001:4860:4860::8888]
	local bhost, bport = proxy:match("^%[([^%]]+)%]:(%d+)$")
	if bhost and bport then
		if bport == "853" then
			return "tls://[" .. bhost .. "]:853"
		elseif bport == "443" then
			return "https://[" .. bhost .. "]/dns-query"
		elseif bport == "53" then
			return "[" .. bhost .. "]:53"
		else
			return "udp://[" .. bhost .. "]:" .. bport
		end
	end

	if proxy:match("^%[([^%]]+)%]$") then
		return proxy
	end

	-- Raw IPv6 without port (e.g. 2001:4860:4860::8888) — never treat final hex group as port
	if valid_ipv6(proxy) then
		return proxy
	end

	local host, port = proxy:match("^([^:]+):(%d+)$")
	if host and port then
		if port == "853" then
			return "tls://" .. host .. ":853"
		elseif port == "443" then
			return "https://" .. host .. "/dns-query"
		elseif port == "53" then
			return host
		else
			return "udp://" .. host .. ":" .. port
		end
	end

	if proxy:match("[a-zA-Z]") and not proxy:match("[^%w%.%-]") then
		local path = ""
		if not proxy:match("/") then
			path = "/dns-query"
		end
		return "https://" .. proxy .. path
	end

	return proxy
end

local function get_fastest_dns()
	if cached_fastest_dns then
		return clone_table(cached_fastest_dns)
	end

	local dns_list = {
		"223.5.5.5", "119.29.29.29",
		"114.114.114.114", "180.76.76.76",
		"114.114.115.115", "223.6.6.6",
		"1.2.4.8", "1.12.12.12",
		"101.226.4.6", "180.184.1.1",
	}
	local test_domain = "www.baidu.com"
	local valid_dns_results = {}

	for _, dns in ipairs(dns_list) do
		local start_time = get_uptime_ms()

		local cmd = string.format(
			"timeout 2 nslookup %s %s 2>/dev/null",
			test_domain,
			dns
		)

		local f = io.popen(cmd)
		if f then
			local output = f:read("*a") or ""
			f:close()

			local elapsed = get_uptime_ms() - start_time
			local parsed_ip
			for ip in output:gmatch("Address%s*%d*%s*:%s*(%d+%.%d+%.%d+%.%d+)") do
				if ip ~= dns then
					parsed_ip = ip
					break
				end
			end
			local is_success =
				parsed_ip
				and not output:match("[Cc]an't find")
				and not output:match("[Tt]imed out")
				and not output:match("[Nn]o servers could be reached")
			if is_success and elapsed >= 0 and elapsed < 2500 then
				table.insert(valid_dns_results, {
					dns = dns,
					latency = elapsed,
				})
			end
		end
	end

	table.sort(valid_dns_results, function(a, b)
		return a.latency < b.latency
	end)

	local result = {}
	local used = {}

	for i = 1, math.min(3, #valid_dns_results) do
		local dns = valid_dns_results[i].dns
		table.insert(result, dns)
		used[dns] = true
	end

	local fallbacks = {
		"223.5.5.5",
		"119.29.29.29",
		"114.114.114.114",
	}

	for _, dns in ipairs(fallbacks) do
		if #result >= 3 then
			break
		end

		if not used[dns] then
			table.insert(result, dns)
			used[dns] = true
		end
	end

	cached_fastest_dns = result
	return clone_table(cached_fastest_dns)
end

local function get_forward_dns_list()
	local forward = uci:get_first("shadowsocksr", "global", "tunnel_forward", "8.8.4.4:53")
	if not forward or forward == "" then
		forward = "8.8.4.4:53"
	end

	local forward_list = {}
	local used = {}

	for proxy in tostring(forward):gmatch("[^%s,;]+") do
		if proxy ~= "" then
			local formatted = format_dns_server(proxy)
			if not used[formatted] then
				table.insert(forward_list, formatted)
				used[formatted] = true
			end
		end
	end

	if #forward_list == 0 then
		forward_list = { format_dns_server(forward) }
	end

	return forward_list
end

local function build_dns_upstreams()
	local fastest_list = get_fastest_dns()
	local nameserver_list = {}
	local proxy_server_list = {}

	for _, dns_ip in ipairs(fastest_list) do
		local formatted = format_dns_server(dns_ip)
		table.insert(nameserver_list, formatted)
		table.insert(proxy_server_list, formatted)
	end

	return {
		["respect-rules"] = true,
		["nameserver"] = nameserver_list,
		["proxy-server-nameserver"] = proxy_server_list
	}
end

local function has_domain_dns_server(list)
	if type(list) ~= "table" then
		return false
	end
	for _, entry in ipairs(list) do
		if type(entry) == "string" then
			local host = parse_dns_server(entry)
			if host and not valid_ipv4(host) and not valid_ipv6(host) then
				return true
			end
		end
	end
	return false
end

local function file_nonempty(path)
	if type(path) ~= "string" or path == "" then
		return false
	end
	local st = nixio.fs.stat(path)
	return st and st.type == "reg" and (tonumber(st.size) or 0) > 0
end

local function has_local_geosite(output_path)
	local candidates = {
		"/usr/share/v2ray/geosite.dat",
		"/etc/openclash/GeoSite.dat",
		"/etc/ssrplus/geosite.dat",
		"/etc/ssrplus/GeoSite.dat",
	}
	if type(output_path) == "string" and output_path ~= "" then
		local dir = output_path:match("^(.+)/[^/]+$")
		if dir then
			candidates[#candidates + 1] = dir .. "/geosite.dat"
			candidates[#candidates + 1] = dir .. "/GeoSite.dat"
		end
	end
	for _, p in ipairs(candidates) do
		if file_nonempty(p) then
			return true
		end
	end
	return false
end

local function ipv6_enabled()
	return uci:get_first("shadowsocksr", "global", "ipv6_support", "0") == "1"
end

local function get_filter_aaaa()
	if ipv6_enabled() then return "0" end
	local value = uci:get_first("shadowsocksr", "global", "filter_aaaa", "1")
	if value == nil or value == "" then
		value = uci:get_first("shadowsocksr", "global", "mosdns_ipv6", "1")
	end
	return value
end

local function build_dns_section(dns_mode, user_dns, opts)
	local result
	local has_user_dns = type(user_dns) == "table" and next(user_dns)
	local overlay_dns = type(opts) == "table" and type(opts.overlay_dns) == "table" and opts.overlay_dns or nil
	local single_node = type(opts) == "table" and opts.single_node == true
	local output_path = type(opts) == "table" and opts.output_path or nil
	dns_mode = tostring(dns_mode or "0")

	if not has_user_dns then
		result = {
			enable = true
		}
	else
		result = clone_table(user_dns)
		result.enable = true
	end

	local fake_ip_active = enable_fake_ip == "1"
	if overlay_dns and overlay_dns["enhanced-mode"] then
		fake_ip_active = overlay_dns["enhanced-mode"] == "fake-ip"
	end

	if fake_ip_active then
		result["enhanced-mode"] = "fake-ip"
		result["fake-ip-range"] = "198.18.0.1/16"
		if not has_nonempty_sequence(result["fake-ip-filter"]) then
			local filter_file = "/etc/ssrplus/fake_ip_filter.list"
			local loaded_filter = load_list_file(filter_file) or { "*.lan", "*.local", "time.*.com", "ntp.*.com" }
			if loaded_filter then
				result["fake-ip-filter"] = loaded_filter
			end
		end
		if result["use-hosts"] == nil then
			result["use-hosts"] = true
		end

		result["fallback"] = get_forward_dns_list()

		if not has_nonempty_sequence(result["default-nameserver"]) then
			result["default-nameserver"] = get_fastest_dns()
		end
		if not has_nonempty_sequence(result["direct-nameserver"]) then
			result["direct-nameserver"] = get_fastest_dns()
		end
		if result["direct-nameserver-follow-policy"] == nil then
			result["direct-nameserver-follow-policy"] = false
		end
		if single_node then
			result["respect-rules"] = false
		elseif result["respect-rules"] == nil then
			result["respect-rules"] = true
		end
		if type(result["fallback-filter"]) ~= "table" then
			local domain_file = "/etc/ssrplus/fallback_domain.list"
			local domain_list = load_list_file(domain_file) or { "+.google.com", "+.facebook.com", "+.youtube.com" }
			local ipcidr_file = "/etc/ssrplus/fallback_ipcidr.list"
			local ipcidr_list = load_list_file(ipcidr_file) or { "240.0.0.0/4" }
			result["fallback-filter"] = {
				domain = domain_list,
				ipcidr = ipcidr_list,
				geoip = true,
				["geoip-code"] = "CN"
			}
		else
			if result["fallback-filter"].geosite then
				result["fallback-filter"].geosite = nil
			end
		end

		if has_local_geosite(output_path) then
			result["nameserver-policy"] = {
				["geosite:geolocation-!cn"] = result["fallback"] or get_forward_dns_list(),
				["geosite:cn,private,apple"] = get_fastest_dns()
			}
		else
			result["nameserver-policy"] = nil
		end
	else
		result["enhanced-mode"] = "redir-host"
		result["fake-ip-range"] = nil
		result["fake-ip-range6"] = nil
		result["fake-ip-filter"] = nil
		result["use-hosts"] = nil
		result["fallback"] = nil
		result["respect-rules"] = nil
		result["fallback-filter"] = nil
		result["nameserver-policy"] = nil
		result["direct-nameserver"] = nil
		result["direct-nameserver-follow-policy"] = nil
	end

	local upstreams = build_dns_upstreams()
	for k, v in pairs(upstreams) do
		if k == "proxy-server-nameserver" then
			result[k] = v
		elseif k == "respect-rules" then
			if single_node then
				result[k] = false
			elseif result[k] == nil and fake_ip_active then
				result[k] = v
			end
		elseif result[k] == nil then
			result[k] = v
		end
	end

	-- Ensure default-nameserver is populated when any DNS list contains domain-based DoH/DoT/DoQ URLs
	if not has_nonempty_sequence(result["default-nameserver"]) then
		if has_domain_dns_server(result["proxy-server-nameserver"])
			or has_domain_dns_server(result["nameserver"])
			or has_domain_dns_server(result["fallback"])
			or has_domain_dns_server(result["direct-nameserver"]) then
			result["default-nameserver"] = get_fastest_dns()
		end
	end

	if dns_mode == "7" then
		result.listen = (overlay_dns and overlay_dns.listen) or "127.0.0.1:5335"
	else
		result.listen = nil
	end

	if overlay_dns and overlay_dns.ipv6 ~= nil then
		result.ipv6 = overlay_dns.ipv6
	else
		result.ipv6 = get_filter_aaaa() ~= "1"
	end

	if result.ipv6 and fake_ip_active then
		result["fake-ip-range6"] = "2001:2::/64"
	else
		result["fake-ip-range6"] = nil
	end

	return result
end

local function prepare(input_path, output_path)
	local doc, err = load_yaml(input_path)
	if not doc then
		io.stderr:write(err or "parse_failed", "\n")
		return false
	end
	if not has_proxy_sections(doc) then
		io.stderr:write("missing_proxy_sections\n")
		return false
	end

	strip_runtime_conflicts(doc)
	local user_dns = nil
	if type(doc.dns) == "table" and next(doc.dns) then
		user_dns = clone_table(doc.dns)
	end

	local filled_groups = fill_empty_proxy_groups(doc)
	local stripped_rules = strip_incompatible_script_rules(doc)

	doc.dns = build_dns_section(dns_mode, user_dns, { output_path = output_path })

	doc.rules = merge_rules_with_direct(doc.rules, doc)
	apply_sniffer_config(doc, enable_fake_ip)

	local udp_count = force_udp_true(doc)

	if doc["unified-delay"] == nil then
		doc["unified-delay"] = true
	end
	if doc["tcp-concurrent"] == nil then
		doc["tcp-concurrent"] = true
	end

	if doc["find-process-mode"] == nil then
		doc["find-process-mode"] = "off"
	end

	if not dump_yaml(output_path, doc) then
		io.stderr:write("dump_failed\n")
		return false
	end
	io.stdout:write(string.format("filled_groups=%d stripped_script_rules=%d udp_enabled=%d\n", filled_groups, stripped_rules, udp_count))
	return true
end

local function merge(raw_path, overlay_path, output_path)
	local raw_doc, raw_err = load_yaml(raw_path)
	if not raw_doc then
		io.stderr:write(raw_err or "parse_failed", "\n")
		return false
	end

	local overlay_doc, overlay_err = load_yaml(overlay_path)
	if not overlay_doc then
		io.stderr:write(overlay_err or "parse_failed", "\n")
		return false
	end

	strip_runtime_conflicts(raw_doc)
	local user_dns = nil
	if type(raw_doc.dns) == "table" and next(raw_doc.dns) then
		user_dns = clone_table(raw_doc.dns)
	end
	local overlay_dns = nil
	if type(overlay_doc.dns) == "table" and next(overlay_doc.dns) then
		overlay_dns = clone_table(overlay_doc.dns)
	end

	local filled_groups = fill_empty_proxy_groups(raw_doc)
	local stripped_rules = strip_incompatible_script_rules(raw_doc)
	local merged = deep_merge(raw_doc, overlay_doc)

	local target_dns = user_dns or {}
	if overlay_dns then
		for k, v in pairs(overlay_dns) do
			target_dns[k] = v
		end
	end
	if not next(target_dns) then
		target_dns = nil
	end
	merged.dns = build_dns_section(dns_mode, target_dns, {
		overlay_dns = overlay_dns,
		output_path = output_path
	})

	merged.rules = merge_rules_with_direct(merged.rules, merged)
	apply_sniffer_config(merged, enable_fake_ip)

	local udp_count = force_udp_true(merged)

	if merged["unified-delay"] == nil then
		merged["unified-delay"] = true
	end
	if merged["tcp-concurrent"] == nil then
		merged["tcp-concurrent"] = true
	end

	if merged["find-process-mode"] == nil then
		merged["find-process-mode"] = "off"
	end

	if not dump_yaml(output_path, merged) then
		io.stderr:write("dump_failed\n")
		return false
	end
	io.stdout:write(string.format("filled_groups=%d stripped_script_rules=%d udp_enabled=%d\n", filled_groups, stripped_rules, udp_count))
	return true
end

local function append_client_policy_rules(runtime_path, sid)
	local doc, err = load_yaml(runtime_path)
	if not doc then
		io.stderr:write(err or "parse_failed", "\n")
		return false
	end

	local valid_policies = {}
	for _, proxy in ipairs(doc.proxies or {}) do
		if type(proxy) == "table" and proxy.name and proxy.name ~= "" then
			valid_policies[tostring(proxy.name)] = true
		end
	end
	for _, group in ipairs(doc["proxy-groups"] or {}) do
		if type(group) == "table" and group.name and group.name ~= "" then
			valid_policies[tostring(group.name)] = true
		end
	end

	local custom_rules = {}
	for _, section in ipairs(read_clash_client_rules_csv(sid)) do
		if tostring(section.enabled or "0") == "1" then
			local ip_addr = tostring(section.ip_addr or "")
			local policy_group = tostring(section.policy_group or "")
			if ip_addr ~= "" and policy_group ~= "" and valid_policies[policy_group] then
				if not ip_addr:find("/", 1, true) then
					ip_addr = ip_addr .. "/32"
				end
				custom_rules[#custom_rules + 1] = string.format("SRC-IP-CIDR,%s,%s", ip_addr, policy_group)
			end
		end
	end

	if #custom_rules == 0 then
		io.stdout:write("client_rules=0\n")
		return true
	end

	local existing_rules = {}
	for _, rule in ipairs(doc.rules or {}) do
		local text = tostring(rule or "")
		if not text:match("^SRC%-IP%-CIDR,") then
			table.insert(existing_rules, rule)
		end
	end

	local new_rules = {}
	local existing_set = {}

	for _, rule in ipairs(custom_rules) do
		if not existing_set[rule] then
			table.insert(new_rules, rule)
			existing_set[rule] = true
		end
	end

	for _, rule in ipairs(existing_rules) do
		if not existing_set[rule] then
			table.insert(new_rules, rule)
			existing_set[rule] = true
		end
	end

	doc.rules = merge_rules_with_direct(new_rules, doc)

	if not dump_yaml(runtime_path, doc) then
		io.stderr:write("dump_failed\n")
		return false
	end
	io.stdout:write(string.format("client_rules=%d\n", #custom_rules))
	return true
end

-- ==================== 基础类型辅助函数 ====================

local function bool_enabled(value)
	return value == "1" or value == 1 or value == true or value == "true"
end

local function split_csv(value)
	local items = {}
	for part in tostring(value or ""):gmatch("[^,%s]+") do
		items[#items + 1] = part
	end
	return items
end

local function get_server_field(sid, option, default)
	local value = uci:get("shadowsocksr", sid, option)
	if value == nil or value == "" then
		return default
	end
	return value
end

-- ==================== ECH 配置获取 ====================

local function command_exists(cmd)
	if command_cache[cmd] ~= nil then
		return command_cache[cmd]
	end

	local safe_cmd = cmd:match("^[%w_%-]+$")
	if not safe_cmd then
		command_cache[cmd] = false
		return false
	end

	local handle = io.popen(string.format("command -v %s 2>/dev/null", safe_cmd))
	if not handle then
		command_cache[cmd] = false
		return false
	end

	local result = handle:read("*a")
	handle:close()

	command_cache[cmd] = result and result:match("%S") ~= nil or false
	return command_cache[cmd]
end

local function is_ech_dns_input(str)
	if type(str) ~= "string" or str == "" then
		return false
	end

	local proto = str:match("^([a-zA-Z0-9%+%-%.]+)://")
	if proto then
		proto = proto:lower()
		return proto == "https" or proto == "doh"
			or proto == "tls" or proto == "dot"
			or proto == "tcp" or proto == "udp"
	end

	local host = parse_dns_server(str)
	if not host then
		return false
	end
	return valid_ipv4(host) or valid_ipv6(host)
end

local function fetch_ech_config(domain, dns_server)
	if type(domain) ~= "string" or domain == ""
		or type(dns_server) ~= "string" or dns_server == "" then
		return nil
	end

	local cache_key = domain .. "|" .. dns_server
	if ech_cache[cache_key] ~= nil then
		return ech_cache[cache_key] or nil
	end

	-- Protocol allowlist aligned with is_ech_dns_input: "", https, doh, tls, dot, tcp, udp.
	local proto = (dns_server:match("^([a-zA-Z0-9%+%-%.]+)://") or ""):lower()

	if proto ~= "" and proto ~= "https" and proto ~= "doh"
		and proto ~= "tls" and proto ~= "dot"
		and proto ~= "tcp" and proto ~= "udp" then
		ech_cache[cache_key] = false
		return nil
	end

	if not command_exists("dig") then
		ech_cache[cache_key] = false
		return nil
	end

	local server, port = parse_dns_server(dns_server)
	if not server then
		ech_cache[cache_key] = false
		return nil
	end

	if not valid_dns_domain(domain) then
		ech_cache[cache_key] = false
		return nil
	end

	-- Distinguish IPv6 / IPv4 / hostname. Reject anything else.
	local safe_server

	if server:find(":", 1, true) then
		if not valid_ipv6(server) then
			ech_cache[cache_key] = false
			return nil
		end
		safe_server = server
	elseif valid_ipv4(server) then
		safe_server = server
	elseif valid_dns_domain(server) then
		safe_server = server
	else
		ech_cache[cache_key] = false
		return nil
	end

	local safe_port
	if port then
		if not port:match("^%d+$") then
			ech_cache[cache_key] = false
			return nil
		end
		local port_num = tonumber(port)
		if not port_num or port_num < 1 or port_num > 65535 then
			ech_cache[cache_key] = false
			return nil
		end
		safe_port = port
	end

	-- Preserve custom DoH URL path (strictly validated against shell metacharacters).
	local doh_path = nil
	if proto == "https" or proto == "doh" then
		local after_scheme = dns_server:gsub("^[a-zA-Z0-9%+%-%.]+://", "")
		local raw_path = after_scheme:match("^[^/]+(/[^?#]*)")
		if raw_path and raw_path ~= "" and raw_path ~= "/" then
			if not raw_path:match("^/[%w%.%-%_%/]+$") then
				ech_cache[cache_key] = false
				return nil
			end
			doh_path = raw_path
		end
	end

	local dig_opts = ""

	if proto == "https" or proto == "doh" then
		dig_opts = doh_path and ("+https=" .. doh_path) or "+https"
		if safe_port and safe_port ~= "443" then
			dig_opts = dig_opts .. " -p " .. safe_port
		end
	elseif proto == "tls" or proto == "dot" then
		dig_opts = "+tls"
		if safe_port and safe_port ~= "853" then
			dig_opts = dig_opts .. " -p " .. safe_port
		end
	elseif proto == "tcp" then
		dig_opts = "+tcp"
		if safe_port and safe_port ~= "53" then
			dig_opts = dig_opts .. " -p " .. safe_port
		end
	else
		if safe_port and safe_port ~= "53" then
			dig_opts = dig_opts .. " -p " .. safe_port
		end
	end

	local cmd = string.format(
		"dig %s +short +time=3 +tries=1 TYPE65 %s @%s 2>/dev/null",
		dig_opts, domain, safe_server)

	local handle = io.popen(cmd)
	if not handle then
		ech_cache[cache_key] = false
		return nil
	end

	local output = handle:read("*a")
	local ok = handle:close()

	-- Lua 5.1 returns exit code 0 on success; Lua 5.2+ returns boolean true.
	if (ok ~= true and ok ~= 0) or not output or output == "" then
		ech_cache[cache_key] = false
		return nil
	end

	local ech = output:match('ech="?([^"%s]+)"?')
	if ech and ech ~= "" then
		ech_cache[cache_key] = ech
		return ech
	end

	ech_cache[cache_key] = false
	return nil
end

local function apply_ech_options(proxy, sid)
	if get_server_field(sid, "enable_ech", "0") ~= "1" then
		return
	end

	local raw_ech_cfg = trim(get_server_field(sid, "ech_config", ""))
	local raw_domain = trim(get_server_field(sid, "ech_domain", ""))

	local ech_base64_result = nil
	local query_server_name = nil

	local domain_part, dns_part = raw_ech_cfg:match("^([%w%-%_]+%.[%w%-%._]+)%+(.+)$")
	if domain_part and dns_part and is_ech_dns_input(dns_part) then
		ech_base64_result = fetch_ech_config(domain_part, dns_part)
		query_server_name = domain_part
	elseif is_ech_dns_input(raw_ech_cfg) and valid_dns_domain(raw_domain) then
		ech_base64_result = fetch_ech_config(raw_domain, raw_ech_cfg)
		query_server_name = raw_domain
	elseif raw_ech_cfg:match("^[A-Za-z0-9%+%/%-%_%=]+$") and #raw_ech_cfg >= 32 then
		ech_base64_result = raw_ech_cfg
		if valid_dns_domain(raw_domain) then
			query_server_name = raw_domain
		end
	elseif valid_dns_domain(raw_domain) then
		query_server_name = raw_domain
	end

	-- Keep ECH enabled even if static config is empty or dig lookup failed,
	-- so Mihomo resolves ECH natively instead of downgrading to plaintext SNI.
	local ech_opts = {
		enable = true
	}
	if ech_base64_result and ech_base64_result ~= "" then
		ech_opts.config = ech_base64_result
	end
	if query_server_name and query_server_name ~= "" then
		ech_opts["query-server-name"] = query_server_name
	end
	proxy["ech-opts"] = ech_opts
end

-- ==================== TUIC 节点 ====================

local function build_tuic_runtime_doc(sid, local_port, socks_port, mode, output_path)
	local server = get_server_field(sid, "server", "")
	local server_port = tonumber(get_server_field(sid, "server_port", "0")) or 0
	local tuic_ip = get_server_field(sid, "tuic_ip", "")
	local tls_host = get_server_field(sid, "tls_host", "")
	local ipstack_prefer = get_server_field(sid, "ipstack_prefer", "")

	local proxy = {
		name = sid,
		type = "tuic",
		server = server,
		port = server_port,
		uuid = get_server_field(sid, "tuic_uuid", ""),
		password = get_server_field(sid, "tuic_passwd", ""),
		["udp-relay-mode"] = get_server_field(sid, "udp_relay_mode", "native"),
		["congestion-controller"] = get_server_field(sid, "congestion_control", "cubic"),
		["skip-cert-verify"] = bool_enabled(get_server_field(sid, "insecure", "0")),
		["disable-sni"] = bool_enabled(get_server_field(sid, "disable_sni", "0")),
		["reduce-rtt"] = bool_enabled(get_server_field(sid, "zero_rtt_handshake", "0")),
		udp = true
	}

	if tuic_ip ~= "" then
		proxy.ip = tuic_ip
	end
	if tls_host ~= "" then
		proxy.sni = tls_host
	end

	local alpn = split_csv(get_server_field(sid, "tuic_alpn", ""))
	if #alpn > 0 then
		proxy.alpn = alpn
	end

	local heartbeat = tonumber(get_server_field(sid, "heartbeat", "0"))
	if heartbeat and heartbeat > 0 then
		proxy["heartbeat-interval"] = heartbeat * 1000
	end

	local timeout = tonumber(get_server_field(sid, "timeout", "0"))
	if timeout and timeout > 0 then
		proxy["request-timeout"] = timeout * 1000
	end

	local max_udp_packet_size = tonumber(get_server_field(sid, "tuic_max_package_size", "0"))
	if max_udp_packet_size and max_udp_packet_size > 0 then
		proxy["max-udp-relay-packet-size"] = max_udp_packet_size
	end

	if ipstack_prefer ~= "" then
		proxy["ip-version"] = ipstack_prefer == "v6first" and "ipv6-prefer" or "ipv4-prefer"
	end

	local listen_port = tonumber(local_port)
	local socks_listen = tonumber(socks_port)

	local doc = {
		["allow-lan"] = true,
		["bind-address"] = ipv6_enabled() and "*" or "0.0.0.0",
		ipv6 = ipv6_enabled(),
		mode = "rule",
		["log-level"] = "silent",
		["find-process-mode"] = "off",
		["unified-delay"] = true,
		["tcp-concurrent"] = true,
		["routing-mark"] = 255,
		proxies = { proxy },
		["proxy-groups"] = {
			{
				name = "PROXY",
				type = "select",
				proxies = { sid }
			}
		},
		rules = { "MATCH,PROXY" },
		tun = { enable = false },
		profile = {
			["store-selected"] = true,
			["store-fake-ip"] = false
		},
		dns = build_dns_section(dns_mode, nil, { single_node = true, output_path = output_path })
	}
	apply_sniffer_config(doc, enable_fake_ip)

	if mode == "socks" then
		if listen_port and listen_port > 0 then
			doc["socks-port"] = listen_port
		end
	else
		if listen_port and listen_port > 0 then
			doc["redir-port"] = listen_port
			doc["tproxy-port"] = listen_port + 1
		end
		if socks_listen and socks_listen > 0 then
			doc["socks-port"] = socks_listen
		end
	end

	if not doc["redir-port"] and not doc["socks-port"] then
		io.stderr:write("invalid_listen_port\n")
		return nil
	end

	if doc["socks-port"] and doc["socks-port"] > 0 then
		local socks5_auth = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_auth", "noauth")
		if socks5_auth == "password" then
			local socks5_user = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_user", "")
			local socks5_pass = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_pass", "")

			if socks5_user == "" or socks5_pass == "" then
				io.stderr:write("警告：SOCKS5 代理未完整配置用户名或密码，已自动降级为无认证模式 (noauth)！\n")
			else
				doc["authentication"] = {
					string.format("%s:%s", socks5_user, socks5_pass)
				}
			end
		end
	end

	return doc
end

local function generate_tuic_runtime(sid, output_path, local_port, socks_port, mode)
	local doc = build_tuic_runtime_doc(sid, local_port, socks_port, mode, output_path)
	if not doc then
		return false
	end
	if not dump_yaml(output_path, doc) then
		io.stderr:write("dump_failed\n")
		return false
	end
	return true
end

-- ==================== 插件选项解析 ====================

local function parse_plugin_opts(value)
	local result = {}
	for part in tostring(value or ""):gmatch("[^;]+") do
		local key, val = part:match("^%s*([^=]+)=?(.*)%s*$")
		if key and key ~= "" then
			result[key] = val or ""
		end
	end
	return result
end

local function split_host_port(value)
	local text = tostring(value or "")
	if text == "" then
		return "", ""
	end
	local host, port = text:match("^%[(.-)%]:(%d+)$")
	if host and port then
		return host, port
	end
	host, port = text:match("^(.-):(%d+)$")
	if host and port then
		return host, port
	end
	return text, ""
end

local function bool_default(value, default)
	if value == nil or value == "" then
		return default
	end
	return bool_enabled(value)
end

local function number_or_nil(value)
	if value == nil or value == "" then
		return nil
	end
	return tonumber(value)
end

local function string_or_nil(value)
	if value == nil or value == "" then
		return nil
	end
	return tostring(value)
end

local build_shadowsocks_plugin

local function first_nonempty(...)
	for i = 1, select("#", ...) do
		local value = select(i, ...)
		if value ~= nil and value ~= "" then
			return value
		end
	end
	return nil
end

local function split_alpn(value)
	local items = {}
	for part in tostring(value or ""):gmatch("[^,;|%s]+") do
		items[#items + 1] = part
	end
	return items
end

local function parse_wireguard_reserved(sid)
	local raw = get_server_field(sid, "reserved", nil)
	local values = {}
	local bytes = {}

	if raw == nil or raw == "" then
		return nil
	end
	if type(raw) == "table" then
		values = raw
	else
		values = { raw }
	end
	for _, item in ipairs(values) do
		local text = tostring(item or "")
		if text ~= "" then
			if not text:match("[^%d,]+") then
				for byte in text:gmatch("%d+") do
					bytes[#bytes + 1] = tonumber(byte)
				end
			else
				local decoded = nixio.bin.b64decode(text)
				if decoded then
					for i = 1, #decoded do
						bytes[#bytes + 1] = decoded:byte(i)
					end
				end
			end
		end
	end
	return #bytes > 0 and bytes or nil
end

local function split_local_addresses(value)
	local items = {}
	if type(value) == "table" then
		for _, item in ipairs(value) do
			if item and item ~= "" then
				items[#items + 1] = tostring(item)
			end
		end
	elseif value and value ~= "" then
		for item in tostring(value):gmatch("[^,%s]+") do
			items[#items + 1] = item
		end
	end
	return items
end

local function split_wireguard_addresses(value)
	local ip, ipv6
	for _, item in ipairs(split_local_addresses(value)) do
		if item:find(":", 1, true) then
			ipv6 = ipv6 or item
		else
			ip = ip or item
		end
	end
	return ip, ipv6
end

local function apply_v2ray_tls_options(proxy, sid)
	local tls = get_server_field(sid, "tls", "0")
	local reality = get_server_field(sid, "reality", "0")
	if tls ~= "1" and reality ~= "1" then
		return
	end

	proxy.tls = true
	proxy.servername = string_or_nil(get_server_field(sid, "tls_host", ""))
	proxy["client-fingerprint"] = string_or_nil(get_server_field(sid, "fingerprint", ""))
	proxy.fingerprint = string_or_nil(get_server_field(sid, "tls_CertSha", ""))
	proxy["skip-cert-verify"] = bool_enabled(get_server_field(sid, "insecure", "0"))

	local alpn = split_alpn(get_server_field(sid, "tls_alpn", ""))
	if #alpn > 0 then
		proxy.alpn = alpn
	end

	if reality == "1" then
		proxy["reality-opts"] = {
			["public-key"] = string_or_nil(get_server_field(sid, "reality_publickey", "")),
			["short-id"] = string_or_nil(get_server_field(sid, "reality_shortid", "")),
			["support-x25519mlkem768"] = bool_enabled(get_server_field(sid, "enable_mldsa65verify", "0"))
		}
	end

	apply_ech_options(proxy, sid)
end

local function apply_trojan_tls_options(proxy, sid)
	proxy.sni = string_or_nil(get_server_field(sid, "tls_host", ""))
	proxy["client-fingerprint"] = string_or_nil(get_server_field(sid, "fingerprint", ""))
	proxy.fingerprint = string_or_nil(get_server_field(sid, "tls_CertSha", ""))
	proxy["skip-cert-verify"] = bool_enabled(get_server_field(sid, "insecure", "0"))

	local alpn = split_alpn(get_server_field(sid, "tls_alpn", ""))
	if #alpn > 0 then
		proxy.alpn = alpn
	end

	if get_server_field(sid, "reality", "0") == "1" then
		proxy["reality-opts"] = {
			["public-key"] = string_or_nil(get_server_field(sid, "reality_publickey", "")),
			["short-id"] = string_or_nil(get_server_field(sid, "reality_shortid", ""))
		}
	end

	apply_ech_options(proxy, sid)
end

-- Xray camel → mihomo kebab（反向字段表）
local XHTTP_FIELD_MAP = {
	headers               = "headers",
	xPaddingBytes         = "x-padding-bytes",
	noGRPCHeader          = "no-grpc-header",
	xPaddingObfsMode      = "x-padding-obfs-mode",
	xPaddingKey           = "x-padding-key",
	xPaddingHeader        = "x-padding-header",
	xPaddingPlacement     = "x-padding-placement",
	xPaddingMethod        = "x-padding-method",
	uplinkHTTPMethod      = "uplink-http-method",
	sessionIDPlacement    = "session-placement",
	sessionIDKey          = "session-key",
	sessionIDTable        = "session-table",
	sessionIDLength       = "session-length",
	seqPlacement          = "seq-placement",
	seqKey                = "seq-key",
	uplinkDataPlacement   = "uplink-data-placement",
	uplinkDataKey         = "uplink-data-key",
	uplinkChunkSize       = "uplink-chunk-size",
	scMaxEachPostBytes    = "sc-max-each-post-bytes",
	scMinPostsIntervalMs  = "sc-min-posts-interval-ms",
}

-- xmux 内部 camel → kebab
local XMUX_FIELD_MAP = {
	maxConcurrency     = "max-concurrency",
	maxConnections     = "max-connections",
	cMaxReuseTimes     = "c-max-reuse-times",
	hMaxRequestTimes   = "h-max-request-times",
	hMaxReusableSecs   = "h-max-reusable-secs",
	hKeepAlivePeriod   = "h-keep-alive-period",
}

local function convert_xhttp_pair(key, value)
	-- xmux → reuse-settings
	if key == "xmux" and type(value) == "table" then
		local out = {}
		for k, v in pairs(value) do
			local mapped = XMUX_FIELD_MAP[k]
			if mapped then
				out[mapped] = v
			end
		end
		if next(out) == nil then return nil, nil end
		return "reuse-settings", out
	end

	-- downloadSettings → download-settings（只保留 xhttp 部分）
	if key == "downloadSettings" and type(value) == "table" then
		local out = {}
		for k, v in pairs(value) do
			if k == "xmux" then
				local nk, nv = convert_xhttp_pair(k, v)
				if nk then out[nk] = nv end
			elseif k == "path" or k == "host" then
				out[k] = v
			elseif XHTTP_FIELD_MAP[k] then
				if not (k == "headers" and type(v) == "table" and next(v) == nil) then
					out[XHTTP_FIELD_MAP[k]] = v
				end
			end
		end
		if next(out) == nil then return nil, nil end
		return "download-settings", out
	end

	if key == "headers" and type(value) == "table" then
		if next(value) == nil then
			return nil, nil
		end
		return "headers", value
	end

	local mapped = XHTTP_FIELD_MAP[key]
	if mapped then
		return mapped, value
	end

	return nil, nil
end

local function apply_xhttp_extra(opts, sid)
	if get_server_field(sid, "enable_xhttp_extra", "0") ~= "1" then
		return
	end
	local raw = get_server_field(sid, "xhttp_extra", "")
	if raw == "" or not ok_jsonc or not jsonc then
		return
	end

	local decoded = nixio.bin.b64decode(raw)
	if not decoded then
		return
	end

	local extra = jsonc.parse(decoded)
	if type(extra) ~= "table" then
		return
	end

	for k, v in pairs(extra) do
		local new_key, new_val = convert_xhttp_pair(k, v)
		if new_key then
			opts[new_key] = new_val
		end
	end
end

local function apply_v2ray_transport_options(proxy, sid)
	local transport = get_server_field(sid, "transport", "raw")
	if transport == "raw" or transport == "tcp" or transport == "" then
		return
	end

	if transport == "ws" then
		proxy.network = "ws"
		proxy["ws-opts"] = {
			path = string_or_nil(get_server_field(sid, "ws_path", "")),
			headers = first_nonempty(get_server_field(sid, "ws_host", ""), get_server_field(sid, "tls_host", "")) and {
				Host = first_nonempty(get_server_field(sid, "ws_host", ""), get_server_field(sid, "tls_host", ""))
			} or nil
		}
	elseif transport == "httpupgrade" then
		proxy.network = "ws"
		proxy["ws-opts"] = {
			path = string_or_nil(get_server_field(sid, "httpupgrade_path", "")),
			headers = first_nonempty(get_server_field(sid, "httpupgrade_host", ""), get_server_field(sid, "tls_host", "")) and {
				Host = first_nonempty(get_server_field(sid, "httpupgrade_host", ""), get_server_field(sid, "tls_host", ""))
			} or nil,
			["v2ray-http-upgrade"] = true
		}
	elseif transport == "h2" then
		local host = first_nonempty(get_server_field(sid, "h2_host", ""), get_server_field(sid, "tls_host", ""))
		proxy.network = "h2"
		proxy["h2-opts"] = {
			host = host and split_alpn(host) or nil,
			path = string_or_nil(get_server_field(sid, "h2_path", ""))
		}
	elseif transport == "grpc" then
		proxy.network = "grpc"
		proxy["grpc-opts"] = {
			["grpc-service-name"] = string_or_nil(get_server_field(sid, "serviceName", ""))
		}
	elseif transport == "xhttp" and proxy.type == "vless" then
		proxy.network = "xhttp"
		proxy["xhttp-opts"] = {
			path = string_or_nil(get_server_field(sid, "xhttp_path", "")),
			host = string_or_nil(get_server_field(sid, "xhttp_host", "")),
			mode = string_or_nil(get_server_field(sid, "xhttp_mode", ""))
		}
		apply_xhttp_extra(proxy["xhttp-opts"], sid)
	end
end

local function can_mihomo_handle_v2ray_transport(protocol, sid)
	local transport = get_server_field(sid, "transport", "raw")
	if transport == "" or transport == "raw" or transport == "tcp" then
		if get_server_field(sid, "tcp_guise", "none") == "http" then
			return false
		end
		return true
	end
	if protocol == "socks" or protocol == "http" then
		return false
	end
	if transport == "ws" or transport == "httpupgrade" or transport == "h2" or transport == "grpc" then
		return true
	end
	return protocol == "vless" and transport == "xhttp"
end

local function build_v2ray_mihomo_proxy(sid)
	local node_type = get_server_field(sid, "type", "")
	local protocol = get_server_field(sid, "v2ray_protocol", "vmess")
	local proxy = {
		name = sid,
		server = get_server_field(sid, "server", ""),
		port = tonumber(get_server_field(sid, "server_port", "0")) or 0,
		udp = true,
		tfo = bool_enabled(get_server_field(sid, "fast_open", "0"))
	}

	if node_type == "socks5" then
		proxy.type = "socks5"
		if get_server_field(sid, "auth_enable", "0") == "1" then
			proxy.username = string_or_nil(get_server_field(sid, "username", ""))
			proxy.password = string_or_nil(get_server_field(sid, "password", ""))
		end
	elseif protocol == "vmess" then
		if not can_mihomo_handle_v2ray_transport(protocol, sid) then
			return nil
		end
		proxy.type = "vmess"
		proxy.uuid = first_nonempty(get_server_field(sid, "vmess_id", ""), get_server_field(sid, "vmess_uuid", "")) or ""
		proxy.alterId = tonumber(get_server_field(sid, "alter_id", "0")) or 0
		proxy.cipher = first_nonempty(get_server_field(sid, "security", ""), get_server_field(sid, "vmess_method", ""), "auto")
		apply_v2ray_tls_options(proxy, sid)
		apply_v2ray_transport_options(proxy, sid)
	elseif protocol == "vless" then
		if not can_mihomo_handle_v2ray_transport(protocol, sid) then
			return nil
		end
		proxy.type = "vless"
		proxy.uuid = get_server_field(sid, "vmess_id", "")
		proxy.flow = string_or_nil(get_server_field(sid, "tls_flow", ""))
		proxy.encryption = get_server_field(sid, "vless_encryption", "")
		apply_v2ray_tls_options(proxy, sid)
		apply_v2ray_transport_options(proxy, sid)
	elseif protocol == "trojan" then
		if not can_mihomo_handle_v2ray_transport(protocol, sid) then
			return nil
		end
		proxy.type = "trojan"
		proxy.password = get_server_field(sid, "password", "")
		apply_trojan_tls_options(proxy, sid)
		apply_v2ray_transport_options(proxy, sid)
	elseif protocol == "shadowsocks" then
		if not can_mihomo_handle_v2ray_transport(protocol, sid) then
			return nil
		end
		proxy.type = "ss"
		proxy.cipher = get_server_field(sid, "encrypt_method_ss", "none")
		proxy.password = get_server_field(sid, "password", "")
		build_shadowsocks_plugin(proxy, sid)
	elseif protocol == "anytls" then
		proxy.type = "anytls"
		proxy.password = get_server_field(sid, "password", "")
		apply_trojan_tls_options(proxy, sid)
		proxy["idle-session-check-interval"] = number_or_nil(get_server_field(sid, "anytls_idle_session_check_interval", ""))
		proxy["idle-session-timeout"] = number_or_nil(get_server_field(sid, "anytls_idle_session_timeout", ""))
		proxy["min-idle-session"] = number_or_nil(get_server_field(sid, "anytls_min_idle_session", ""))
	elseif protocol == "hysteria2" then
		proxy.type = "hysteria2"
		proxy.password = get_server_field(sid, "hy2_auth", "")
		proxy.ports = string_or_nil(get_server_field(sid, "port_range", ""))
		proxy.up = string_or_nil(get_server_field(sid, "uplink_capacity", "")) and (get_server_field(sid, "uplink_capacity", "") .. " Mbps") or nil
		proxy.down = string_or_nil(get_server_field(sid, "downlink_capacity", "")) and (get_server_field(sid, "downlink_capacity", "") .. " Mbps") or nil
		proxy.sni = string_or_nil(get_server_field(sid, "tls_host", ""))
		proxy.fingerprint = string_or_nil(get_server_field(sid, "tls_CertSha", ""))
		proxy["skip-cert-verify"] = bool_enabled(get_server_field(sid, "insecure", "0"))
		local alpn = split_alpn(get_server_field(sid, "tls_alpn", ""))
		if #alpn > 0 then
			proxy.alpn = alpn
		end
		if get_server_field(sid, "flag_obfs", "0") == "1" then
			local obfs_type = get_server_field(sid, "obfs_type", "")
			proxy.obfs = string_or_nil(obfs_type)
			proxy["obfs-password"] = string_or_nil(get_server_field(sid, "salamander", ""))
			if obfs_type == "gecko" then
				local min = tonumber(get_server_field(sid, "obfs_MinPacketSize", "")) or 512
				local max = tonumber(get_server_field(sid, "obfs_MaxPacketSize", "")) or 1200
				if min <= 0 or min > max or max > 2048 then
					min = 512
					max = 1200
				end
				proxy["obfs-min-packet-size"] = min
				proxy["obfs-max-packet-size"] = max
			end
		end
	elseif protocol == "socks" then
		if not can_mihomo_handle_v2ray_transport(protocol, sid) then
			return nil
		end
		proxy.type = "socks5"
		if get_server_field(sid, "socks_ver", "5") ~= "5" then
			return nil
		end
		if get_server_field(sid, "auth_enable", "0") == "1" then
			proxy.username = string_or_nil(get_server_field(sid, "username", ""))
			proxy.password = string_or_nil(get_server_field(sid, "password", ""))
		end
		apply_v2ray_tls_options(proxy, sid)
	elseif protocol == "http" then
		if not can_mihomo_handle_v2ray_transport(protocol, sid) then
			return nil
		end
		proxy.type = "http"
		if get_server_field(sid, "auth_enable", "0") == "1" then
			proxy.username = string_or_nil(get_server_field(sid, "username", ""))
			proxy.password = string_or_nil(get_server_field(sid, "password", ""))
		end
		apply_v2ray_tls_options(proxy, sid)
	elseif protocol == "wireguard" then
		local ip, ipv6 = split_wireguard_addresses(get_server_field(sid, "local_addresses", ""))
		proxy.type = "wireguard"
		proxy["private-key"] = get_server_field(sid, "private_key", "")
		proxy["public-key"] = get_server_field(sid, "peer_pubkey", "")
		proxy["pre-shared-key"] = string_or_nil(get_server_field(sid, "preshared_key", ""))
		proxy.ip = ip
		proxy.ipv6 = ipv6
		proxy["allowed-ips"] = split_local_addresses(get_server_field(sid, "allowedips", "0.0.0.0/0"))
		proxy.reserved = parse_wireguard_reserved(sid)
		proxy["persistent-keepalive"] = number_or_nil(get_server_field(sid, "keepaliveperiod", ""))
		proxy.mtu = number_or_nil(get_server_field(sid, "mtu", ""))
	elseif protocol == "snell" then
		proxy.type = "snell"
		proxy.psk = get_server_field(sid, "snell_psk", "")
		proxy.version = tonumber(get_server_field(sid, "snell_version", "4")) or 4
		proxy.reuse = get_server_field(sid, "snell_reuse", "0") == "1"
		proxy.udp = proxy.version >= 3
		local obfs_mode = string_or_nil(get_server_field(sid, "snell_obfs", ""))
		local obfs_host = string_or_nil(get_server_field(sid, "snell_obfs_host", ""))
		if obfs_mode or obfs_host then
			proxy["obfs-opts"] = {
				mode = obfs_mode,
				host = obfs_host
			}
		end
	else
		return nil
	end

	if not proxy.server or proxy.server == "" or not proxy.port or proxy.port == 0 then
		return nil
	end
	if proxy.type == "snell" and (not proxy.psk or proxy.psk == "") then
		return nil
	end
	return proxy
end

local function build_single_proxy_runtime_doc(proxy, local_port, socks_port, mode, output_path)
	local listen_port = tonumber(local_port)
	local socks_listen = tonumber(socks_port)

	local doc = {
		["allow-lan"] = true,
		["bind-address"] = ipv6_enabled() and "*" or "0.0.0.0",
		ipv6 = ipv6_enabled(),
		mode = "rule",
		["log-level"] = "silent",
		["find-process-mode"] = "off",
		["unified-delay"] = true,
		["tcp-concurrent"] = true,
		["routing-mark"] = 255,
		proxies = { proxy },
		["proxy-groups"] = {
			{
				name = "PROXY",
				type = "select",
				proxies = { proxy.name }
			}
		},
		rules = { "MATCH,PROXY" },
		tun = { enable = false },
		profile = {
			["store-selected"] = true,
			["store-fake-ip"] = false
		},
		dns = build_dns_section(dns_mode, nil, { single_node = true, output_path = output_path })
	}
	apply_sniffer_config(doc, enable_fake_ip)

	if mode == "socks" then
		if listen_port and listen_port > 0 then
			doc["socks-port"] = listen_port
		end
	else
		if listen_port and listen_port > 0 then
			doc["redir-port"] = listen_port
			doc["tproxy-port"] = listen_port + 1
		end
		if socks_listen and socks_listen > 0 then
			doc["socks-port"] = socks_listen
		end
	end

	if not doc["redir-port"] and not doc["socks-port"] then
		io.stderr:write("invalid_listen_port\n")
		return nil
	end

	if doc["socks-port"] and doc["socks-port"] > 0 then
		local socks5_auth = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_auth", "noauth")
		if socks5_auth == "password" then
			local socks5_user = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_user", "")
			local socks5_pass = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_pass", "")

			if socks5_user == "" or socks5_pass == "" then
				io.stderr:write("警告：SOCKS5 代理未完整配置用户名或密码，已自动降级为无认证模式 (noauth)！\n")
			else
				doc["authentication"] = {
					string.format("%s:%s", socks5_user, socks5_pass)
				}
			end
		end
	end

	return doc
end

-- ==================== 插件处理 ====================

local function pick_plugin_opt(plugin_opts, ...)
	for i = 1, select("#", ...) do
		local key = select(i, ...)
		local value = plugin_opts[key]
		if value ~= nil and value ~= "" then
			return value
		end
	end
	return nil
end

local function parse_plugin_headers(plugin_opts)
	local headers = {}
	local raw_headers = pick_plugin_opt(plugin_opts, "headers", "header")

	if raw_headers and ok_jsonc and jsonc then
		local decoded = jsonc.parse(raw_headers)
		if type(decoded) == "table" then
			for key, value in pairs(decoded) do
				headers[tostring(key)] = tostring(value)
			end
		end
	end

	if raw_headers and next(headers) == nil then
		for part in tostring(raw_headers):gmatch("[^|,]+") do
			local key, value = part:match("^%s*([^=:]+)%s*[:=]%s*(.-)%s*$")
			if key and key ~= "" and value and value ~= "" then
				headers[key] = value
			end
		end
	end

	for key, value in pairs(plugin_opts) do
		local header_name = key:match("^headers[%.:](.+)$")
			or key:match("^header[%.:](.+)$")
			or key:match("^header_(.+)$")
		if header_name and header_name ~= "" and value ~= "" then
			headers[header_name] = value
		end
	end

	return next(headers) and headers or nil
end

local function get_plugin_client_fingerprint(sid, plugin_opts)
	return string_or_nil(
		pick_plugin_opt(
			plugin_opts,
			"client-fingerprint",
			"client_fingerprint",
			"fingerprint"
		) or get_server_field(sid, "fingerprint", "")
	)
end

local function normalize_plugin_name(plugin)
	local value = tostring(plugin or ""):lower()
	if value == "" or value == "none" then
		return ""
	end
	if value == "simple-obfs" then
		return "obfs-local"
	end
	if value == "obfs" then
		return "obfs-local"
	end
	if value == "shadowtls" then
		return "shadow-tls"
	end
	if value == "gost" then
		return "gost-plugin"
	end
	if value == "kcp-tun" then
		return "kcptun"
	end
	return value
end

function build_shadowsocks_plugin(proxy, sid)
	local plugin = normalize_plugin_name(get_server_field(sid, "plugin", ""))
	local plugin_opts = parse_plugin_opts(get_server_field(sid, "plugin_opts", ""))

	if plugin == "" then
		return
	end

	if plugin == "obfs-local" then
		proxy.plugin = "obfs"
		proxy["plugin-opts"] = {
			mode = pick_plugin_opt(plugin_opts, "obfs", "mode") or "http",
			host = string_or_nil(pick_plugin_opt(plugin_opts, "obfs-host", "obfs_host", "host"))
		}
		return
	end

	if plugin == "v2ray-plugin" or plugin == "xray-plugin" then
		proxy.plugin = "v2ray-plugin"
		proxy["plugin-opts"] = {
			mode = pick_plugin_opt(plugin_opts, "mode") or "websocket",
			tls = bool_default(pick_plugin_opt(plugin_opts, "tls"), false),
			fingerprint = string_or_nil(pick_plugin_opt(plugin_opts, "fingerprint")),
			["skip-cert-verify"] = bool_default(pick_plugin_opt(plugin_opts, "skip-cert-verify", "skip_cert_verify", "insecure"), false),
			host = string_or_nil(pick_plugin_opt(plugin_opts, "host")),
			path = string_or_nil(pick_plugin_opt(plugin_opts, "path")),
			mux = bool_default(pick_plugin_opt(plugin_opts, "mux"), false),
			headers = parse_plugin_headers(plugin_opts),
			["v2ray-http-upgrade"] = bool_default(pick_plugin_opt(plugin_opts, "v2ray-http-upgrade", "v2ray_http_upgrade"), false)
		}
		return
	end

	if plugin == "gost-plugin" then
		proxy.plugin = "gost-plugin"
		proxy["plugin-opts"] = {
			mode = pick_plugin_opt(plugin_opts, "mode") or "websocket",
			tls = bool_default(pick_plugin_opt(plugin_opts, "tls"), false),
			fingerprint = string_or_nil(pick_plugin_opt(plugin_opts, "fingerprint")),
			["skip-cert-verify"] = bool_default(pick_plugin_opt(plugin_opts, "skip-cert-verify", "skip_cert_verify", "insecure"), false),
			host = string_or_nil(pick_plugin_opt(plugin_opts, "host")),
			path = string_or_nil(pick_plugin_opt(plugin_opts, "path")),
			mux = bool_default(pick_plugin_opt(plugin_opts, "mux"), false),
			headers = parse_plugin_headers(plugin_opts)
		}
		return
	end

	if plugin == "shadow-tls" then
		local host, port = split_host_port(pick_plugin_opt(plugin_opts, "host") or "")
		local version
		if plugin_opts.v3 == "1" or plugin_opts.version == "3" then
			version = 3
		elseif plugin_opts.v2 == "1" or plugin_opts.version == "2" then
			version = 2
		elseif plugin_opts.v1 == "1" or plugin_opts.version == "1" then
			version = 1
		end
		proxy.plugin = "shadow-tls"
		proxy["client-fingerprint"] = get_plugin_client_fingerprint(sid, plugin_opts)
		proxy["plugin-opts"] = {
			host = host ~= "" and host or nil,
			port = number_or_nil(port),
			password = string_or_nil(pick_plugin_opt(plugin_opts, "passwd", "password")),
			version = version
		}
		return
	end

	if plugin == "restls" then
		proxy.plugin = "restls"
		proxy["client-fingerprint"] = get_plugin_client_fingerprint(sid, plugin_opts)
		proxy["plugin-opts"] = {
			host = string_or_nil(pick_plugin_opt(plugin_opts, "host")),
			password = string_or_nil(pick_plugin_opt(plugin_opts, "passwd", "password")),
			["version-hint"] = string_or_nil(pick_plugin_opt(plugin_opts, "version-hint", "version_hint")),
			["restls-script"] = string_or_nil(pick_plugin_opt(plugin_opts, "restls-script", "restls_script"))
		}
		return
	end

	if plugin == "kcptun" then
		proxy.plugin = "kcptun"
		proxy["plugin-opts"] = {
			key = string_or_nil(pick_plugin_opt(plugin_opts, "key", "passwd", "password")),
			crypt = string_or_nil(pick_plugin_opt(plugin_opts, "crypt")),
			mode = string_or_nil(pick_plugin_opt(plugin_opts, "mode")),
			conn = number_or_nil(pick_plugin_opt(plugin_opts, "conn")),
			autoexpire = number_or_nil(pick_plugin_opt(plugin_opts, "autoexpire")),
			scavengettl = number_or_nil(pick_plugin_opt(plugin_opts, "scavengettl")),
			mtu = number_or_nil(pick_plugin_opt(plugin_opts, "mtu")),
			ratelimit = number_or_nil(pick_plugin_opt(plugin_opts, "ratelimit")),
			sndwnd = number_or_nil(pick_plugin_opt(plugin_opts, "sndwnd")),
			rcvwnd = number_or_nil(pick_plugin_opt(plugin_opts, "rcvwnd")),
			datashard = number_or_nil(pick_plugin_opt(plugin_opts, "datashard")),
			parityshard = number_or_nil(pick_plugin_opt(plugin_opts, "parityshard")),
			dscp = number_or_nil(pick_plugin_opt(plugin_opts, "dscp")),
			nocomp = bool_default(pick_plugin_opt(plugin_opts, "nocomp"), false),
			acknodelay = bool_default(pick_plugin_opt(plugin_opts, "acknodelay"), false),
			nodelay = number_or_nil(pick_plugin_opt(plugin_opts, "nodelay")),
			interval = number_or_nil(pick_plugin_opt(plugin_opts, "interval")),
			resend = number_or_nil(pick_plugin_opt(plugin_opts, "resend")),
			sockbuf = number_or_nil(pick_plugin_opt(plugin_opts, "sockbuf")),
			smuxver = number_or_nil(pick_plugin_opt(plugin_opts, "smuxver")),
			smuxbuf = number_or_nil(pick_plugin_opt(plugin_opts, "smuxbuf")),
			framesize = number_or_nil(pick_plugin_opt(plugin_opts, "framesize")),
			streambuf = number_or_nil(pick_plugin_opt(plugin_opts, "streambuf")),
			keepalive = number_or_nil(pick_plugin_opt(plugin_opts, "keepalive"))
		}
		return
	end

	proxy.plugin = plugin
	if next(plugin_opts) then
		proxy["plugin-opts"] = plugin_opts
	end
end

local function build_kcptun_plugin(proxy, sid)
	if not bool_enabled(get_server_field(sid, "kcp_enable", "0")) then
		return
	end

	proxy.plugin = "kcptun"
	proxy.port = tonumber(get_server_field(sid, "kcp_port", "0")) or proxy.port
	proxy["plugin-opts"] = {
		key = get_server_field(sid, "kcp_password", ""),
		mode = "fast",
		mtu = 1350
	}
end

local function build_shadowsocks_runtime_doc(sid, local_port, socks_port, mode, output_path)
	local server = get_server_field(sid, "server", "")
	local server_port = tonumber(get_server_field(sid, "server_port", "0")) or 0
	local method = get_server_field(sid, "encrypt_method_ss", "none")
	local password = get_server_field(sid, "password", "")

	local proxy = {
		name = sid,
		type = "ss",
		server = server,
		port = server_port,
		cipher = method,
		password = password,
		udp = true,
		tfo = bool_enabled(get_server_field(sid, "fast_open", "0"))
	}

	if get_server_field(sid, "type", "") == "ss" then
		build_kcptun_plugin(proxy, sid)
	end
	if proxy.plugin == nil then
		build_shadowsocks_plugin(proxy, sid)
	end

	local doc = {
		["allow-lan"] = true,
		["bind-address"] = ipv6_enabled() and "*" or "0.0.0.0",
		ipv6 = ipv6_enabled(),
		mode = "rule",
		["log-level"] = "silent",
		["find-process-mode"] = "off",
		["unified-delay"] = true,
		["tcp-concurrent"] = true,
		["routing-mark"] = 255,
		proxies = { proxy },
		["proxy-groups"] = {
			{
				name = "PROXY",
				type = "select",
				proxies = { sid }
			}
		},
		rules = { "MATCH,PROXY" },
		tun = { enable = false },
		profile = {
			["store-selected"] = true,
			["store-fake-ip"] = false
		},
		dns = build_dns_section(dns_mode, nil, { single_node = true, output_path = output_path })
	}
	apply_sniffer_config(doc, enable_fake_ip)

	local listen_port = tonumber(local_port)
	local socks_listen = tonumber(socks_port)
	if mode == "socks" then
		if listen_port and listen_port > 0 then
			doc["socks-port"] = listen_port
		end
	else
		if listen_port and listen_port > 0 then
			doc["redir-port"] = listen_port
			doc["tproxy-port"] = listen_port + 1
		end
		if socks_listen and socks_listen > 0 then
			doc["socks-port"] = socks_listen
		end
	end

	if not doc["redir-port"] and not doc["socks-port"] then
		io.stderr:write("invalid_listen_port\n")
		return nil
	end

	if doc["socks-port"] and doc["socks-port"] > 0 then
		local socks5_auth = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_auth", "noauth")
		if socks5_auth == "password" then
			local socks5_user = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_user", "")
			local socks5_pass = uci:get_first("shadowsocksr", "socks5_proxy", "socks5_pass", "")

			if socks5_user == "" or socks5_pass == "" then
				io.stderr:write("警告：SOCKS5 代理未完整配置用户名或密码，已自动降级为无认证模式 (noauth)！\n")
			else
				doc["authentication"] = {
					string.format("%s:%s", socks5_user, socks5_pass)
				}
			end
		end
	end

	return doc
end

local function generate_shadowsocks_runtime(sid, output_path, local_port, socks_port, mode)
	local doc = build_shadowsocks_runtime_doc(sid, local_port, socks_port, mode, output_path)
	if not doc then
		return false
	end
	if not dump_yaml(output_path, doc) then
		io.stderr:write("dump_failed\n")
		return false
	end
	return true
end

local function generate_v2ray_runtime(sid, output_path, local_port, socks_port, mode)
	local proxy = build_v2ray_mihomo_proxy(sid)
	if not proxy then
		io.stderr:write("unsupported_or_invalid_v2ray_node\n")
		return false
	end
	local doc = build_single_proxy_runtime_doc(proxy, local_port, socks_port, mode, output_path)
	if not doc then
		return false
	end
	if not dump_yaml(output_path, doc) then
		io.stderr:write("dump_failed\n")
		return false
	end
	return true
end

local function build_shadowsocks_server_doc(sid)
	local server_port = tonumber(get_server_field(sid, "server_port", "0")) or 0
	local method = get_server_field(sid, "encrypt_method_ss", "aes-128-gcm")
	local password = get_server_field(sid, "password", "")
	local listener = {
		name = sid,
		type = "shadowsocks",
		listen = "::",
		port = server_port,
		cipher = method,
		password = password,
		udp = true,
		tfo = bool_enabled(get_server_field(sid, "fast_open", "0"))
	}

	local plugin = normalize_plugin_name(get_server_field(sid, "plugin", ""))
	if plugin == "obfs-local" then
		local plugin_opts = parse_plugin_opts(get_server_field(sid, "plugin_opts", ""))
		listener.obfs = plugin_opts.obfs or plugin_opts.mode or "http"
		listener.obfs_opts = {
			mode = plugin_opts.obfs or plugin_opts.mode or "http",
			host = plugin_opts["obfs-host"] or plugin_opts.obfs_host or plugin_opts.host or nil
		}
	end

	return {
		["allow-lan"] = true,
		["bind-address"] = "*",
		["log-level"] = "silent",
		["find-process-mode"] = "off",
		listeners = { listener }
	}
end

local function generate_shadowsocks_server(sid, output_path)
	local doc = build_shadowsocks_server_doc(sid)
	if not dump_yaml(output_path, doc) then
		io.stderr:write("dump_failed\n")
		return false
	end
	return true
end

local function build_mihomo_listener_doc(sid)
	local ltype = get_server_field(sid, "type", "")
	local server_port = tonumber(get_server_field(sid, "server_port", "0")) or 0
	local listener = {
		name = sid,
		type = ltype,
		listen = "::",
		port = server_port
	}

	if ltype == "vmess" then
		listener.users = {
			{
				username = "1",
				uuid = get_server_field(sid, "uuid", ""),
				alterId = tonumber(get_server_field(sid, "alter_id", "0")) or 0
			}
		}
	elseif ltype == "vless" then
		listener.users = {
			{
				username = "1",
				uuid = get_server_field(sid, "uuid", ""),
				flow = string_or_nil(get_server_field(sid, "flow", ""))
			}
		}
	elseif ltype == "trojan" then
		listener.users = {
			{
				username = "1",
				password = get_server_field(sid, "trojan_password", "")
			}
		}
	elseif ltype == "shadowsocks" then
		listener.type = "shadowsocks"
		listener.cipher = get_server_field(sid, "security", "chacha20-ietf-poly1305")
		listener.password = get_server_field(sid, "ss_password", "")
		listener.udp = true
	else
		return nil
	end

	local network = get_server_field(sid, "network", "tcp")
	if network == "ws" then
		listener["ws-path"] = string_or_nil(get_server_field(sid, "ws_path", "/"))
	elseif network == "grpc" then
		listener["grpc-service-name"] = string_or_nil(get_server_field(sid, "grpc_service", ""))
	end

	local cert = get_server_field(sid, "certpath", "")
	local key = get_server_field(sid, "keypath", "")
	if cert ~= "" and key ~= "" then
		listener.certificate = cert
		listener["private-key"] = key
	end

	return {
		["allow-lan"] = true,
		["bind-address"] = "*",
		["log-level"] = "silent",
		["find-process-mode"] = "off",
		listeners = { listener }
	}
end

local function generate_mihomo_listener(sid, output_path)
	local doc = build_mihomo_listener_doc(sid)
	if not doc then
		io.stderr:write("unsupported_listener\n")
		return false
	end
	if not dump_yaml(output_path, doc) then
		io.stderr:write("dump_failed\n")
		return false
	end
	return true
end

-- ==================== 命令行入口 ====================

local action = arg[1]
if action == "validate" then
	os.exit(validate(arg[2]) and 0 or 1)
elseif action == "filter" then
	os.exit(filter(arg[2], arg[3]) and 0 or 1)
elseif action == "prepare" then
	os.exit(prepare(arg[2], arg[3]) and 0 or 1)
elseif action == "merge" then
	os.exit(merge(arg[2], arg[3], arg[4]) and 0 or 1)
elseif action == "append_client_policy_rules" then
	os.exit(append_client_policy_rules(arg[2], arg[3]) and 0 or 1)
elseif action == "tuic" then
	os.exit(generate_tuic_runtime(arg[2], arg[3], arg[4], arg[5], arg[6]) and 0 or 1)
elseif action == "ss" then
	os.exit(generate_shadowsocks_runtime(arg[2], arg[3], arg[4], arg[5], arg[6]) and 0 or 1)
elseif action == "v2ray" then
	os.exit(generate_v2ray_runtime(arg[2], arg[3], arg[4], arg[5], arg[6]) and 0 or 1)
elseif action == "ss_server" then
	os.exit(generate_shadowsocks_server(arg[2], arg[3]) and 0 or 1)
elseif action == "v2ray_server" then
	os.exit(generate_mihomo_listener(arg[2], arg[3]) and 0 or 1)
else
	io.stderr:write("usage: clash_yaml.lua validate <yaml> | filter <yaml> <words> | prepare <input> <output> | merge <raw> <overlay> <output> | append_client_policy_rules <runtime_yaml> <sid> | tuic <sid> <output> <local_port> [socks_port] [mode] | ss <sid> <output> <local_port> [socks_port] [mode] | v2ray <sid> <output> <local_port> [socks_port] [mode] | ss_server <sid> <output> | v2ray_server <sid> <output>\n")
	os.exit(1)
end
