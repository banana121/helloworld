#!/bin/sh
# ============================================================
# update_dashboard.sh
# SSR Plus+ Dashboard updater
# ============================================================

. /lib/functions.sh

# ---------- 日志 ----------
LOG_OUT() {
	local msg="$1"
	logger -t "shadowsocksr-dashboard" "$msg" 2>/dev/null
	echo "$msg"
}

LOG_WARN() {
	local msg="$1"
	logger -t "shadowsocksr-dashboard" "WARN: $msg" 2>/dev/null
	echo "WARN: $msg"
}

# ---------- 参数校验 ----------
DASH_NAME="${1:-}"
DASH_TYPE="${2:-}"

case "$DASH_NAME" in
	Dashboard|Yacd|Metacubexd|Zashboard) ;;
	*)
		LOG_WARN "Invalid dashboard name: ${DASH_NAME}"
		exit 1
		;;
esac

case "$DASH_TYPE" in
	Official|Meta) ;;
	*)
		LOG_WARN "Invalid dashboard type: ${DASH_TYPE}"
		exit 1
		;;
esac

# ---------- 镜像配置 ----------
get_component_mirror() {
	if [ -n "${COMPONENT_MIRROR:-}" ]; then
		printf '%s' "$COMPONENT_MIRROR"
		return 0
	fi
	uci -q get shadowsocksr.@global[0].component_mirror 2>/dev/null || printf '%s' "direct"
}

mirror_wrap_url() {
	local raw_url="$1"
	local mirror

	mirror="$(get_component_mirror)"
	case "$mirror" in
		gh-proxy)
			printf 'https://gh-proxy.com/%s' "$raw_url"
			;;
		gh-proxy_org)
			printf 'https://gh-proxy.org/%s' "$raw_url"
			;;
		ghproxy_link)
			printf 'https://ghproxy.link/%s' "$raw_url"
			;;
		ghfast)
			printf 'https://ghfast.top/%s' "$raw_url"
			;;
		*)
			printf '%s' "$raw_url"
			;;
	esac
}

# ---------- ETag 缓存 ----------
ETAG_CACHE="/etc/ssrplus/etag"

normalize_etag() {
	printf '%s' "${1:-}" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/^[Ww]\///;s/^"//;s/"$//'
}

get_path_hash() {
	printf '%s' "$1" | md5sum | cut -d' ' -f1
}

GET_ETAG_FIELD_BY_PATH() {
	local path="$1"
	local field="$2"
	local path_hash
	[ -f "$ETAG_CACHE" ] || return 1

	path_hash="$(get_path_hash "$path")"

	awk -v hash="$path_hash" -v field="$field" '
		$0 ~ "^\\[" hash "\\]" { found=1; next }
		/^\[/ { found=0 }
		found && index($0, field "=") == 1 {
			print substr($0, length(field) + 2)
			exit
		}
	' "$ETAG_CACHE" | sed 's/^"//;s/"$//'
}

GET_ETAG_BY_PATH() {
	local raw
	raw="$(GET_ETAG_FIELD_BY_PATH "$1" "etag")" || return 1
	normalize_etag "$raw"
}

GET_ETAG_URL_BY_PATH() {
	GET_ETAG_FIELD_BY_PATH "$1" "url"
}

SAVE_ETAG_TO_CACHE() {
	local raw_url="$1"
	local clean_etag
	local raw_path="$3"
	local now
	local path_hash
	local url etag path time temp_file

	clean_etag="$(normalize_etag "$2")"
	[ -n "$clean_etag" ] || return 0

	url="\"${raw_url}\""
	etag="\"${clean_etag}\""
	path="\"${raw_path}\""
	now="\"$(date '+%Y-%m-%d %H:%M:%S' | tr -d '\r\n')\""
	path_hash="$(get_path_hash "$raw_path")"

	mkdir -p "$(dirname "$ETAG_CACHE")" || return 1
	[ -f "$ETAG_CACHE" ] || echo "# ETag Cache File" > "$ETAG_CACHE" || return 1

	if grep -q "^\[$path_hash\]" "$ETAG_CACHE" 2>/dev/null; then
		temp_file="${ETAG_CACHE}.tmp.$$"
		awk -v hash="$path_hash" \
			-v new_url="$url" \
			-v new_etag="$etag" \
			-v new_path="$path" \
			-v new_time="$now" '
			$0 ~ "^\\[" hash "\\]" {
				print
				found=1
				next
			}
			/^\[/ { found=0 }
			found && /^url=/ { print "url=" new_url; next }
			found && /^path=/ { print "path=" new_path; next }
			found && /^etag=/ { print "etag=" new_etag; next }
			found && /^time=/ { print "time=" new_time; next }
			{ print }
		' "$ETAG_CACHE" > "$temp_file" && mv -f "$temp_file" "$ETAG_CACHE"

		local result=$?
		rm -f "$temp_file"
		return "$result"
	else
		cat >> "$ETAG_CACHE" << EOF

[$path_hash]
url=$url
path=$path
etag=$etag
time=$now
EOF
		return $?
	fi
}

# ---------- 校验与解压工具 ----------
busybox_has_applet() {
	command -v busybox >/dev/null 2>&1 && busybox --list 2>/dev/null | grep -qx "$1"
}

validate_archive_entries() {
	local entry
	local count=0
	while IFS= read -r entry; do
		[ -n "$entry" ] || continue
		count=$((count + 1))
		case "$entry" in
			/*|*\\*|..|../*|*/..|*/../*)
				return 1
				;;
		esac
	done
	[ "$count" -gt 0 ]
}

validate_zip_archive() {
	local zip_file="$1"
	local entries

	if command -v unzip >/dev/null 2>&1; then
		if entries="$(unzip -Z1 "$zip_file" 2>/dev/null)"; then
			printf '%s\n' "$entries" | validate_archive_entries
			return $?
		fi
		entries="$(unzip -l "$zip_file" 2>/dev/null)" || return 1
	elif busybox_has_applet unzip; then
		entries="$(busybox unzip -l "$zip_file" 2>/dev/null)" || return 1
	else
		return 1
	fi

	printf '%s\n' "$entries" | awk '
		/^[[:space:]]*-+/ { sep++; next }
		sep == 1 && NF >= 4 {
			sub(/^[[:space:]]*[0-9]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "")
			print
		}
	' | validate_archive_entries
}

extract_zip_archive() {
	local zip_file="$1"
	local dest_dir="$2"

	if command -v unzip >/dev/null 2>&1; then
		unzip -oq "$zip_file" -d "$dest_dir" >/dev/null 2>&1
	elif busybox_has_applet unzip; then
		busybox unzip -o "$zip_file" -d "$dest_dir" >/dev/null 2>&1
	else
		return 1
	fi
}

validate_dashboard_dir() {
	local dashboard_dir="$1"
	local index_file="${dashboard_dir%/}/index.html"
	local ref=""
	local asset=""
	local script_found=0

	[ -s "$index_file" ] || return 1

	while IFS= read -r ref; do
		[ -n "$ref" ] || continue
		ref="${ref%%#*}"
		ref="${ref%%\?*}"

		case "$ref" in
			""|http://*|https://*|//*|data:*|mailto:*) continue ;;
		esac

		ref="${ref#./}"
		ref="${ref#/}"

		case "$ref" in
			""|*\\*|..|../*|*/..|*/../*) return 1 ;;
		esac

		case "$ref" in
			*.js|*.css)
				asset="${dashboard_dir%/}/$ref"
				[ -s "$asset" ] || return 1
				[ "${ref##*.}" = "js" ] && script_found=1
				;;
		esac
	done <<-EOF
$(grep -oE "(src|href)[[:space:]]*=[[:space:]]*['\"][^'\"]+['\"]" "$index_file" 2>/dev/null | sed "s/^[^=]*=[[:space:]]*['\"]//;s/['\"]$//")
EOF

	[ "$script_found" -eq 1 ]
}

# ---------- 下载器（精简版 + ETag） ----------
DEFAULT_UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
DOWNLOADED_ETAG=""

DOWNLOAD_FAILURE_OUTPUT() {
	local exit_code="$1"
	local http_code="$2"
	local output="$3"

	if [ -n "$output" ]; then
		printf '%s' "$output"
	elif [ -n "$http_code" ] && [ "$http_code" != "000" ]; then
		printf 'HTTP status %s' "$http_code"
	elif [ -n "$exit_code" ]; then
		printf 'curl exit code %s' "$exit_code"
	else
		printf 'unknown error'
	fi
}

# 下载 + ETag 304 判断（不提前写缓存，由调用方在校验并原子安装成功后保存 ETag）
DOWNLOAD_FILE_CURL() {
	[ -n "${1:-}" ] && [ -n "${2:-}" ] || return 1
	local DOWNLOAD_URL="$1"
	local DOWNLOAD_PATH="$2"
	local FILE_PATH="$3"
	local CANONICAL_URL="$4"
	local DOWNLOAD_UA="${5:-$DEFAULT_UA}"

	local HEADER_TMP="${TMP_DIR}/header"
	local DOWNLOAD_TMP="${TMP_DIR}/download.tmp"
	local HTTP_CODE=""
	local EXIT_CODE=1
	local CURL_OUTPUT=""
	local OUTPUT=""
	local CACHED_ETAG=""
	local CACHED_URL=""
	local ETAG_HEADER=""

	DOWNLOADED_ETAG=""

	# ---- ETag 读取（仅当已安装目录校验通过且 URL 匹配时启用 If-None-Match） ----
	CACHED_ETAG="$(GET_ETAG_BY_PATH "$FILE_PATH" 2>/dev/null || true)"
	CACHED_URL="$(GET_ETAG_URL_BY_PATH "$FILE_PATH" 2>/dev/null || true)"
	if [ -n "$CACHED_ETAG" ] && [ "$CACHED_URL" = "$CANONICAL_URL" ] && validate_dashboard_dir "$FILE_PATH"; then
		ETAG_HEADER="If-None-Match: \"${CACHED_ETAG}\""
	fi

	rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"

	if [ -n "$ETAG_HEADER" ]; then
		CURL_OUTPUT="$(curl -w "\n%{http_code}" -SsL \
			--connect-timeout 10 --max-time 45 \
			--retry 1 \
			-D "$HEADER_TMP" \
			-H "User-Agent: ${DOWNLOAD_UA}" \
			-H "$ETAG_HEADER" \
			"$DOWNLOAD_URL" -o "$DOWNLOAD_TMP" 2>&1)"
	else
		CURL_OUTPUT="$(curl -w "\n%{http_code}" -SsL \
			--connect-timeout 10 --max-time 45 \
			--retry 1 \
			-D "$HEADER_TMP" \
			-H "User-Agent: ${DOWNLOAD_UA}" \
			"$DOWNLOAD_URL" -o "$DOWNLOAD_TMP" 2>&1)"
	fi
	EXIT_CODE=$?
	HTTP_CODE="$(printf '%s\n' "$CURL_OUTPUT" | tail -n 1)"

	# 304：远端文件未修改。
	if [ "$EXIT_CODE" -eq 0 ] && [ "$HTTP_CODE" = "304" ] && validate_dashboard_dir "$FILE_PATH"; then
		rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
		return 2
	fi

	# 下载失败。
	if [ "$EXIT_CODE" -ne 0 ] || [ "$HTTP_CODE" != "200" ]; then
		OUTPUT="$(printf '%s\n' "$CURL_OUTPUT" | sed '$d' | grep -a 'curl:' | tail -n 1)"
		OUTPUT="$(DOWNLOAD_FAILURE_OUTPUT "$EXIT_CODE" "$HTTP_CODE" "$OUTPUT")"
		LOG_OUT "【${DOWNLOAD_PATH}】Download Failed:【${OUTPUT}】"
		rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
		return 1
	fi

	# 保存下载文件。
	if ! mv -f "$DOWNLOAD_TMP" "$DOWNLOAD_PATH"; then
		LOG_OUT "【${DOWNLOAD_PATH}】Download Failed:【Unable to save download file】"
		rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
		return 1
	fi

	# 提取响应 ETag。
	local RAW_ETAG
	RAW_ETAG="$(grep -i '^etag:' "$HEADER_TMP" 2>/dev/null | tail -n 1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r\n')"
	DOWNLOADED_ETAG="$(normalize_etag "$RAW_ETAG")"

	rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
	return 0
}

# ---------- 锁与临时目录 ----------
LOCK_DIR="/tmp/lock"
LOCK_FILE="${LOCK_DIR}/shadowsocksr_dashboard.lock"
TMP_DIR=""
NEW_FILE_DIR=""
OLD_FILE_DIR=""
TARGET_FILE_DIR=""
LOCK_FD_OPEN=0
LOCK_ACQUIRED=0

set_lock() {
	if [ "${LOCK_ACQUIRED:-0}" -eq 1 ] && [ "${LOCK_FD_OPEN:-0}" -eq 1 ]; then
		return 0
	fi
	LOCK_ACQUIRED=0

	mkdir -p "$LOCK_DIR" || {
		LOG_WARN "Failed to create dashboard lock directory"
		return 1
	}

	# 使用追加方式打开锁文件，避免截断文件内容或变更 inode。
	exec 9>>"$LOCK_FILE" 2>/dev/null || {
		LOG_WARN "Failed to open dashboard lock file"
		return 1
	}
	LOCK_FD_OPEN=1

	local waited=0
	while ! flock -x -n 9 2>/dev/null; do
		if [ "$waited" -ge 5 ]; then
			LOG_WARN "Failed to acquire dashboard lock"
			exec 9>&- 2>/dev/null
			LOCK_FD_OPEN=0
			LOCK_ACQUIRED=0
			return 1
		fi
		sleep 1
		waited=$((waited + 1))
	done

	LOCK_ACQUIRED=1
	return 0
}

del_lock() {
	if [ "${LOCK_ACQUIRED:-0}" -eq 1 ]; then
		flock -u 9 2>/dev/null
		LOCK_ACQUIRED=0
	fi

	if [ "${LOCK_FD_OPEN:-0}" -eq 1 ]; then
		exec 9>&- 2>/dev/null
		LOCK_FD_OPEN=0
	fi

	return 0
}

# ---------- 清理与恢复 ----------
cleanup_dashboard_tmp() {
	# 如果目标目录不存在，而旧目录仍然存在，
	# 说明更新可能在替换过程中被中断。
	# 优先恢复旧面板，避免清理时误删原有面板。
	if [ -n "${TARGET_FILE_DIR:-}" ] && [ -n "${OLD_FILE_DIR:-}" ] && [ ! -e "$TARGET_FILE_DIR" ] &&
		[ ! -L "$TARGET_FILE_DIR" ] && [ -d "$OLD_FILE_DIR" ]; then
		if ! mv "$OLD_FILE_DIR" "$TARGET_FILE_DIR" >/dev/null 2>&1; then
			LOG_WARN "Failed to restore old dashboard directory: $OLD_FILE_DIR"
		fi
	fi

	# 清理普通临时目录。
	[ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR" >/dev/null 2>&1
	[ -n "$NEW_FILE_DIR" ] && rm -rf "$NEW_FILE_DIR" >/dev/null 2>&1

	# 只有目标目录存在时才允许删除 OLD_FILE_DIR。
	# 如果恢复失败且目标目录仍然缺失，必须保留旧目录。
	if [ -n "${OLD_FILE_DIR:-}" ] && [ -d "$OLD_FILE_DIR" ]; then
		if [ -n "${TARGET_FILE_DIR:-}" ] &&
			{ [ -e "$TARGET_FILE_DIR" ] || [ -L "$TARGET_FILE_DIR" ]; }; then
			rm -rf "$OLD_FILE_DIR" >/dev/null 2>&1
		else
			LOG_WARN "Preserving old dashboard directory because restore failed: $OLD_FILE_DIR"
		fi
	fi
}

restore_old_dashboard() {
	rm -rf "$TARGET_FILE_DIR" >/dev/null 2>&1
	if [ -d "$OLD_FILE_DIR" ]; then
		mv "$OLD_FILE_DIR" "$TARGET_FILE_DIR" >/dev/null 2>&1
	fi
}

log_unzip_error() {
	LOG_OUT "Control Panel【$DASH_NAME - $DASH_TYPE】Unzip Error!"
	exit 2
}

# ---------- 主流程 ----------

# 获取共享排他锁。
if ! set_lock; then
	LOG_WARN "Control Panel【$DASH_NAME - $DASH_TYPE】Unable to acquire update lock!"
	exit 1
fi

# 获取锁后立即安装 EXIT 清理钩子。
trap 'cleanup_dashboard_tmp; del_lock' EXIT

# 信号处理统一交由 EXIT trap 清理。
trap 'exit 1' HUP INT TERM

# 创建临时目录。
TMP_DIR="$(mktemp -d /tmp/ssr-dash.XXXXXX)"
if [ -z "$TMP_DIR" ] || [ ! -d "$TMP_DIR" ]; then
	LOG_OUT "Control Panel【$DASH_NAME - $DASH_TYPE】Failed to create temp directory!"
	exit 1
fi

DASH_FILE_DIR="${TMP_DIR}/dash.zip"
DASH_FILE_TMP="${TMP_DIR}/dash"

# ---------- 面板下载配置 ----------
if [ "$DASH_NAME" = "Dashboard" ]; then
	UNPACK_FILE_DIR="/usr/share/shadowsocksr/ui/dashboard/"
	if [ "$DASH_TYPE" = "Official" ]; then
		DOWNLOAD_PATH="https://codeload.github.com/ayanamist/clash-dashboard/zip/refs/heads/gh-pages"
		FILE_PATH_INCLUDE="clash-dashboard-gh-pages"
	else
		DOWNLOAD_PATH="https://codeload.github.com/MetaCubeX/Razord-meta/zip/refs/heads/gh-pages"
		FILE_PATH_INCLUDE="Razord-meta-gh-pages"
	fi
elif [ "$DASH_NAME" = "Yacd" ]; then
	UNPACK_FILE_DIR="/usr/share/shadowsocksr/ui/yacd/"
	if [ "$DASH_TYPE" = "Official" ]; then
		DOWNLOAD_PATH="https://codeload.github.com/haishanh/yacd/zip/refs/heads/gh-pages"
		FILE_PATH_INCLUDE="yacd-gh-pages"
	else
		DOWNLOAD_PATH="https://codeload.github.com/MetaCubeX/Yacd-meta/zip/refs/heads/gh-pages"
		FILE_PATH_INCLUDE="Yacd-meta-gh-pages"
	fi
elif [ "$DASH_NAME" = "Zashboard" ]; then
	UNPACK_FILE_DIR="/usr/share/shadowsocksr/ui/zashboard/"
	DOWNLOAD_PATH="https://codeload.github.com/Zephyruso/zashboard/zip/refs/heads/gh-pages-cdn-fonts"
	FILE_PATH_INCLUDE="zashboard-gh-pages-cdn-fonts"
else
	UNPACK_FILE_DIR="/usr/share/shadowsocksr/ui/metacubexd/"
	DOWNLOAD_PATH="https://codeload.github.com/MetaCubeX/metacubexd/zip/refs/heads/gh-pages"
	FILE_PATH_INCLUDE="metacubexd-gh-pages"
fi

TARGET_FILE_DIR="${UNPACK_FILE_DIR%/}"
TARGET_PARENT_DIR="$(dirname "$TARGET_FILE_DIR")"
NEW_FILE_DIR="${TARGET_PARENT_DIR}/.shadowsocksr_dashboard_new.$$"
OLD_FILE_DIR="${TARGET_PARENT_DIR}/.shadowsocksr_dashboard_old.$$"

EFFECTIVE_URL="$(mirror_wrap_url "$DOWNLOAD_PATH")"
# ---------- 下载 ----------
DOWNLOAD_FILE_CURL "$EFFECTIVE_URL" "$DASH_FILE_DIR" "$TARGET_FILE_DIR" "$DOWNLOAD_PATH"
DOWNLOAD_RESULT=$?

# 镜像失败时回退到直连。
if [ "$DOWNLOAD_RESULT" -eq 1 ] && [ "$EFFECTIVE_URL" != "$DOWNLOAD_PATH" ]; then
	LOG_WARN "Mirror download failed, falling back to direct URL"
	DOWNLOAD_FILE_CURL "$DOWNLOAD_PATH" "$DASH_FILE_DIR" "$TARGET_FILE_DIR" "$DOWNLOAD_PATH"
	DOWNLOAD_RESULT=$?
fi

# ---------- 安装 ----------
if [ "$DOWNLOAD_RESULT" -eq 0 ] && [ -s "$DASH_FILE_DIR" ]; then
	if validate_zip_archive "$DASH_FILE_DIR"; then
		rm -rf "$DASH_FILE_TMP" "$NEW_FILE_DIR" "$OLD_FILE_DIR" >/dev/null 2>&1
		mkdir -p "$DASH_FILE_TMP" >/dev/null 2>&1 || log_unzip_error
		if extract_zip_archive "$DASH_FILE_DIR" "$DASH_FILE_TMP" && [ -d "${DASH_FILE_TMP}/${FILE_PATH_INCLUDE}" ]; then
			mkdir -p "$NEW_FILE_DIR" >/dev/null 2>&1 || log_unzip_error
			cp -rf "${DASH_FILE_TMP}/${FILE_PATH_INCLUDE}"/. "$NEW_FILE_DIR" >/dev/null 2>&1 || log_unzip_error
			validate_dashboard_dir "$NEW_FILE_DIR" || log_unzip_error

			mkdir -p "$TARGET_PARENT_DIR" >/dev/null 2>&1 || log_unzip_error
			# 先将原面板移动到 OLD_FILE_DIR。
			if [ -d "$TARGET_FILE_DIR" ]; then
				mv "$TARGET_FILE_DIR" "$OLD_FILE_DIR" >/dev/null 2>&1 || log_unzip_error
			fi
			# 再将新面板移动到目标目录。
			if mv "$NEW_FILE_DIR" "$TARGET_FILE_DIR" >/dev/null 2>&1 && validate_dashboard_dir "$TARGET_FILE_DIR"; then
				# ETag 缓存失败不影响已经完成的面板安装。
				if [ -n "$DOWNLOADED_ETAG" ]; then
					if ! SAVE_ETAG_TO_CACHE "$DOWNLOAD_PATH" "$DOWNLOADED_ETAG" "$TARGET_FILE_DIR"; then
						LOG_WARN "Control Panel【$DASH_NAME - $DASH_TYPE】Failed to save ETag cache!"
					fi
				fi
				LOG_OUT "Control Panel【$DASH_NAME - $DASH_TYPE】Download Successful!"
				exit 0
			else
				restore_old_dashboard
				log_unzip_error
			fi
		else
			log_unzip_error
		fi
	else
		log_unzip_error
	fi
elif [ "$DOWNLOAD_RESULT" -eq 2 ]; then
	# 304：已有面板无需更新。
	if validate_dashboard_dir "$TARGET_FILE_DIR"; then
		LOG_OUT "Control Panel【$DASH_NAME - $DASH_TYPE】Download Successful!"
		exit 0
	else
		log_unzip_error
	fi
else
	LOG_OUT "Control Panel【$DASH_NAME - $DASH_TYPE】Download Error!"
	exit 1
fi
