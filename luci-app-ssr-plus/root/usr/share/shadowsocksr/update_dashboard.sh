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

	uci -q get shadowsocksr.@global[0].component_mirror 2>/dev/null ||
		printf '%s' "direct"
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

# 保留服务器返回的完整 ETag，包括 W/ 和双引号。
normalize_etag() {
	local etag

	etag="$(printf '%s' "${1:-}" |
		sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"

	case "$etag" in
		\"*\"|W/\"*\")
			printf '%s' "$etag"
			;;
		*)
			return 1
			;;
	esac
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
		$0 == "[" hash "]" {
			found=1
			next
		}
		/^\[/ {
			found=0
		}
		found && index($0, field "=") == 1 {
			print substr($0, length(field) + 2)
			exit
		}
	' "$ETAG_CACHE"
}

GET_ETAG_BY_PATH() {
	local raw

	raw="$(GET_ETAG_FIELD_BY_PATH "$1" "etag")" || return 1
	[ -n "$raw" ] || return 1

	# 新格式直接保存完整 ETag。
	case "$raw" in
		\"*\"|W/\"*\")
			normalize_etag "$raw"
			;;
		*)
			# 兼容旧版本缓存：
			# 旧版保存的是剥离双引号后的 ETag。
			printf '"%s"' "$raw"
			;;
	esac
}

GET_ETAG_URL_BY_PATH() {
	local raw

	raw="$(GET_ETAG_FIELD_BY_PATH "$1" "url")" || return 1
	[ -n "$raw" ] || return 1

	case "$raw" in
		\"*\")
			raw="${raw#\"}"
			raw="${raw%\"}"
			;;
	esac

	printf '%s' "$raw"
}

SAVE_ETAG_TO_CACHE() {
	local raw_url="$1"
	local clean_etag
	local raw_path="$3"
	local now
	local path_hash
	local url etag path temp_file

	clean_etag="$(normalize_etag "$2")" || return 0
	[ -n "$clean_etag" ] || return 0

	url="\"${raw_url}\""
	etag="$clean_etag"
	path="\"${raw_path}\""
	now="\"$(date '+%Y-%m-%d %H:%M:%S' | tr -d '\r\n')\""
	path_hash="$(get_path_hash "$raw_path")"

	mkdir -p "$(dirname "$ETAG_CACHE")" || return 1

	if [ ! -f "$ETAG_CACHE" ]; then
		echo "# ETag Cache File" > "$ETAG_CACHE" || return 1
	fi

	temp_file="${ETAG_CACHE}.tmp.$$"

	# 删除同一 hash 的旧 section，并压缩多余空行。
	# 延迟输出空行，避免文件开头和末尾残留空行。
	if ! awk -v hash="$path_hash" '
		BEGIN {
			printed = 0
			blank = 0
		}

		$0 == "[" hash "]" {
			skip=1
			next
		}

		/^\[/ {
			skip=0
		}

		!skip {
			if ($0 == "") {
				blank=1
			} else {
				if (blank && printed)
					print ""

				print
				printed=1
				blank=0
			}
		}
	' "$ETAG_CACHE" > "$temp_file"; then
		rm -f "$temp_file"
		return 1
	fi

	# 追加新 section，仅保留一个分隔空行。
	if ! cat >> "$temp_file" << EOF

[$path_hash]
url=$url
path=$path
etag=$etag
time=$now
EOF
	then
		rm -f "$temp_file"
		return 1
	fi

	if ! mv -f "$temp_file" "$ETAG_CACHE"; then
		rm -f "$temp_file"
		return 1
	fi

	return 0
}

# ---------- 路径与文件检查 ----------
path_exists() {
	[ -e "$1" ] || [ -L "$1" ]
}

busybox_has_applet() {
	command -v busybox >/dev/null 2>&1 &&
		busybox --list 2>/dev/null | grep -qx "$1"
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

# ---------- ZIP 路径检查 ----------
#
# 仅检查 ZIP 条目路径，防止路径穿越。
#
# 不再依赖 zipinfo 或 unzip -Z -v。
# ZIP 文件类型在解压后统一检查。
validate_zip_archive() {
	local zip_file="$1"
	local entries

	if command -v unzip >/dev/null 2>&1; then
		if entries="$(unzip -Z1 "$zip_file" 2>/dev/null)"; then
			printf '%s\n' "$entries" |
				validate_archive_entries || return 1
		else
			entries="$(unzip -l "$zip_file" 2>/dev/null)" || return 1

			printf '%s\n' "$entries" | awk '
				/^[[:space:]]*-+/ {
					sep++
					next
				}

				sep == 1 && NF >= 4 {
					sub(/^[[:space:]]*[0-9]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "")
					print
				}
			' | validate_archive_entries || return 1
		fi

	elif busybox_has_applet unzip; then
		entries="$(busybox unzip -l "$zip_file" 2>/dev/null)" || return 1

		printf '%s\n' "$entries" | awk '
			/^[[:space:]]*-+/ {
				sep++
				next
			}

			sep == 1 && NF >= 4 {
				sub(/^[[:space:]]*[0-9]+[[:space:]]+[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/, "")
				print
			}
		' | validate_archive_entries || return 1
	else
		return 1
	fi

	return 0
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

# ---------- 解压结果检查 ----------
validate_extracted_files() {
	local directory="$1"
	local result

	[ -d "$directory" ] || return 1
	[ ! -L "$directory" ] || return 1

	# 拒绝符号链接。
	# 不使用 find -quit，兼容 BusyBox find。
	result="$(find "$directory" -type l -print 2>/dev/null)" || return 1
	[ -z "$result" ] || return 1

	# 仅允许普通文件和目录。
	result="$(find "$directory" ! -type f ! -type d -print 2>/dev/null)" || return 1
	[ -z "$result" ] || return 1

	return 0
}

validate_dashboard_dir() {
	local dashboard_dir="$1"
	local index_file="${dashboard_dir%/}/index.html"
	local ref=""
	local asset=""
	local script_found=0

	[ -d "$dashboard_dir" ] || return 1
	[ ! -L "$dashboard_dir" ] || return 1
	[ -s "$index_file" ] || return 1

	validate_extracted_files "$dashboard_dir" || return 1

	while IFS= read -r ref; do
		[ -n "$ref" ] || continue

		ref="${ref%%#*}"
		ref="${ref%%\?*}"

		case "$ref" in
			""|http://*|https://*|//*|data:*|mailto:*)
				continue
				;;
		esac

		ref="${ref#./}"
		ref="${ref#/}"

		case "$ref" in
			""|*\\*|..|../*|*/..|*/../*)
				return 1
				;;
		esac

		case "$ref" in
			*.js|*.css)
				asset="${dashboard_dir%/}/$ref"
				[ -s "$asset" ] || return 1

				[ "${ref##*.}" = "js" ] && script_found=1
				;;
		esac
	done << EOF
$(grep -oE "(src|href)[[:space:]]*=[[:space:]]*['\"][^'\"]+['\"]" "$index_file" 2>/dev/null |
	sed "s/^[^=]*=[[:space:]]*['\"]//;s/['\"]$//")
EOF

	[ "$script_found" -eq 1 ]
}

# ---------- 下载器 ----------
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

DOWNLOAD_FILE_CURL() {
	[ -n "${1:-}" ] && [ -n "${2:-}" ] || return 1

	local DOWNLOAD_URL="$1"
	local DOWNLOAD_OUTPUT="$2"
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
	local RAW_ETAG=""

	DOWNLOADED_ETAG=""

	# 只有已安装目录有效且 URL 匹配时才启用 ETag。
	CACHED_ETAG="$(GET_ETAG_BY_PATH "$FILE_PATH" 2>/dev/null || true)"
	CACHED_URL="$(GET_ETAG_URL_BY_PATH "$FILE_PATH" 2>/dev/null || true)"

	if [ -n "$CACHED_ETAG" ] &&
		[ "$CACHED_URL" = "$CANONICAL_URL" ] &&
		validate_dashboard_dir "$FILE_PATH"; then
		ETAG_HEADER="If-None-Match: ${CACHED_ETAG}"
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
	if [ "$EXIT_CODE" -eq 0 ] &&
		[ "$HTTP_CODE" = "304" ] &&
		validate_dashboard_dir "$FILE_PATH"; then

		rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
		return 2
	fi

	# 下载失败。
	if [ "$EXIT_CODE" -ne 0 ] || [ "$HTTP_CODE" != "200" ]; then
		OUTPUT="$(printf '%s\n' "$CURL_OUTPUT" |
			sed '$d' | grep -a 'curl:' | tail -n 1)"

		OUTPUT="$(DOWNLOAD_FAILURE_OUTPUT "$EXIT_CODE" "$HTTP_CODE" "$OUTPUT")"

		LOG_OUT "【${DOWNLOAD_URL}】Download Failed:【${OUTPUT}】"

		rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
		return 1
	fi

	# 保存下载文件。
	if ! mv -f "$DOWNLOAD_TMP" "$DOWNLOAD_OUTPUT"; then
		LOG_OUT "【${DOWNLOAD_URL}】Download Failed:【Unable to save download file】"

		rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
		return 1
	fi

	# 提取最后一个响应头中的 ETag。
	RAW_ETAG="$(grep -i '^etag:' "$HEADER_TMP" 2>/dev/null |
		tail -n 1 |
		sed 's/^[^:]*:[[:space:]]*//' |
		tr -d '\r\n')"

	DOWNLOADED_ETAG="$(normalize_etag "$RAW_ETAG" 2>/dev/null || true)"

	rm -f "$HEADER_TMP" "$DOWNLOAD_TMP"
	return 0
}

# ---------- 锁 ----------
LOCK_DIR="/tmp/lock"
LOCK_FILE="${LOCK_DIR}/shadowsocksr_dashboard.lock"

LOCK_FD_OPEN=0
LOCK_ACQUIRED=0

set_lock() {
	if [ "${LOCK_FD_OPEN:-0}" -eq 1 ] &&
		[ "${LOCK_ACQUIRED:-0}" -eq 1 ]; then
		return 0
	fi

	if [ "${LOCK_FD_OPEN:-0}" -eq 1 ]; then
		exec 9>&- 2>/dev/null
		LOCK_FD_OPEN=0
	fi

	LOCK_ACQUIRED=0

	mkdir -p "$LOCK_DIR" || {
		LOG_WARN "Failed to create dashboard lock directory"
		return 1
	}

	# 追加方式打开锁文件，避免截断文件或改变 inode。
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

# ---------- 临时目录与备份目录 ----------
TMP_DIR=""
DASH_FILE_DIR=""
DASH_FILE_TMP=""

TARGET_FILE_DIR=""
TARGET_PARENT_DIR=""

NEW_FILE_DIR=""
OLD_FILE_DIR=""

BACKUP_KEY=""

cleanup_dashboard_tmp() {
	# 目标不存在时，只在旧目录本身有效的情况下尝试恢复。
	if [ -n "${TARGET_FILE_DIR:-}" ] &&
		[ -n "${OLD_FILE_DIR:-}" ] &&
		! path_exists "$TARGET_FILE_DIR" &&
		path_exists "$OLD_FILE_DIR"; then

		if validate_dashboard_dir "$OLD_FILE_DIR"; then
			if ! mv "$OLD_FILE_DIR" "$TARGET_FILE_DIR" >/dev/null 2>&1; then
				LOG_WARN "Failed to restore old dashboard directory: $OLD_FILE_DIR"
			fi
		else
			LOG_WARN "Preserving invalid old dashboard directory for inspection: $OLD_FILE_DIR"
		fi
	fi

	# 清理临时目录。
	[ -n "$TMP_DIR" ] &&
		rm -rf "$TMP_DIR" >/dev/null 2>&1

	[ -n "$NEW_FILE_DIR" ] &&
		rm -rf "$NEW_FILE_DIR" >/dev/null 2>&1

	# 只有正式目录通过完整校验后，才删除本次旧目录。
	if [ -n "${OLD_FILE_DIR:-}" ] &&
		path_exists "$OLD_FILE_DIR"; then

		if validate_dashboard_dir "$TARGET_FILE_DIR"; then
			rm -rf "$OLD_FILE_DIR" >/dev/null 2>&1
		else
			LOG_WARN "Preserving old dashboard directory because target is not valid: $TARGET_FILE_DIR"
		fi
	fi
}

restore_old_dashboard() {
	# 必须先确认备份存在且有效，不能先删除正式目录。
	if ! validate_dashboard_dir "$OLD_FILE_DIR"; then
		LOG_WARN "Old dashboard directory is missing or invalid: $OLD_FILE_DIR"
		return 1
	fi

	if path_exists "$TARGET_FILE_DIR"; then
		if ! rm -rf "$TARGET_FILE_DIR" >/dev/null 2>&1; then
			LOG_WARN "Failed to remove invalid dashboard directory: $TARGET_FILE_DIR"
			return 1
		fi
	fi

	if ! mv "$OLD_FILE_DIR" "$TARGET_FILE_DIR" >/dev/null 2>&1; then
		LOG_WARN "Failed to restore old dashboard directory: $OLD_FILE_DIR"
		return 1
	fi

	validate_dashboard_dir "$TARGET_FILE_DIR"
}

# ---------- 异常退出备份恢复 ----------
#
# 备份命名格式：
# .shadowsocksr_dashboard_old_<目标目录名称>.<PID>
#
# 获取全局排他锁后：
#
# 正式目录有效：
#   清理遗留旧备份。
#
# 正式目录无效或不存在：
#   没有残留备份：允许继续安装。
#   唯一有效残留备份：自动恢复。
#   多个残留备份：拒绝猜测，终止更新。
#   唯一残留备份无效：保留备份并终止更新。
#
# 不依赖 PID 存活状态判断。
# 不保留正常更新产生的历史版本。
prepare_old_dashboard() {
	local old_dir
	local stale_count=0
	local valid_count=0
	local valid_dir=""

	# 当前 PID 对应的目录可能是 PID 重用后遗留的备份。
	# 不能将其当成当前进程的空目录，也不能覆盖。
	if path_exists "$OLD_FILE_DIR"; then
		LOG_WARN "Dashboard backup path already exists: $OLD_FILE_DIR"
		return 1
	fi

	# 清理异常退出留下的 NEW 临时目录。
	for old_dir in \
		"${TARGET_PARENT_DIR}/.shadowsocksr_dashboard_new_${BACKUP_KEY}".*; do

		path_exists "$old_dir" || continue

		rm -rf "$old_dir" >/dev/null 2>&1 ||
			LOG_WARN "Failed to remove stale dashboard temporary directory: $old_dir"
	done

	for old_dir in \
		"${TARGET_PARENT_DIR}/.shadowsocksr_dashboard_old_${BACKUP_KEY}".*; do

		path_exists "$old_dir" || continue

		stale_count=$((stale_count + 1))

		if validate_dashboard_dir "$old_dir"; then
			valid_count=$((valid_count + 1))
			valid_dir="$old_dir"
		fi
	done

	# 当前面板有效时，残留旧备份已不再是必要的恢复材料。
	if validate_dashboard_dir "$TARGET_FILE_DIR"; then
		for old_dir in \
			"${TARGET_PARENT_DIR}/.shadowsocksr_dashboard_old_${BACKUP_KEY}".*; do

			path_exists "$old_dir" || continue

			rm -rf "$old_dir" >/dev/null 2>&1 ||
				LOG_WARN "Failed to remove stale dashboard backup: $old_dir"
		done

		return 0
	fi

	# 没有历史备份，允许继续安装。
	if [ "$stale_count" -eq 0 ]; then
		return 0
	fi

	# 多个历史备份无法确定恢复顺序，不自动选择。
	if [ "$stale_count" -gt 1 ]; then
		LOG_WARN "Multiple stale dashboard backups found for ${BACKUP_KEY}; refusing automatic recovery"
		return 1
	fi

	# 唯一历史备份必须有效。
	if [ "$valid_count" -ne 1 ]; then
		LOG_WARN "No valid stale dashboard backup found for ${BACKUP_KEY}"
		return 1
	fi

	# 先验证备份，再移除无效目标。
	if path_exists "$TARGET_FILE_DIR"; then
		if ! rm -rf "$TARGET_FILE_DIR" >/dev/null 2>&1; then
			LOG_WARN "Failed to remove invalid dashboard target: $TARGET_FILE_DIR"
			return 1
		fi
	fi

	if ! mv "$valid_dir" "$TARGET_FILE_DIR" >/dev/null 2>&1; then
		LOG_WARN "Failed to recover stale dashboard backup: $valid_dir"
		return 1
	fi

	if ! validate_dashboard_dir "$TARGET_FILE_DIR"; then
		LOG_WARN "Recovered dashboard directory failed validation: $TARGET_FILE_DIR"
		return 1
	fi

	LOG_OUT "Recovered previous dashboard directory for ${BACKUP_KEY}"
	return 0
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

# 同一个目标目录使用同一个备份标识。
# 例如 Dashboard Official 和 Dashboard Meta 共用 dashboard 目录。
BACKUP_KEY="$(basename "$TARGET_FILE_DIR")"

NEW_FILE_DIR="${TARGET_PARENT_DIR}/.shadowsocksr_dashboard_new_${BACKUP_KEY}.$$"
OLD_FILE_DIR="${TARGET_PARENT_DIR}/.shadowsocksr_dashboard_old_${BACKUP_KEY}.$$"

EFFECTIVE_URL="$(mirror_wrap_url "$DOWNLOAD_PATH")"

# ---------- 异常退出备份检查 ----------
if ! prepare_old_dashboard; then
	LOG_WARN "Control Panel【$DASH_NAME - $DASH_TYPE】Unable to prepare previous dashboard backup!"
	exit 1
fi

# ---------- 下载 ----------
DOWNLOAD_FILE_CURL \
	"$EFFECTIVE_URL" \
	"$DASH_FILE_DIR" \
	"$TARGET_FILE_DIR" \
	"$DOWNLOAD_PATH"

DOWNLOAD_RESULT=$?

# 镜像失败时回退到直连。
if [ "$DOWNLOAD_RESULT" -eq 1 ] &&
	[ "$EFFECTIVE_URL" != "$DOWNLOAD_PATH" ]; then

	LOG_WARN "Mirror download failed, falling back to direct URL"

	DOWNLOAD_FILE_CURL \
		"$DOWNLOAD_PATH" \
		"$DASH_FILE_DIR" \
		"$TARGET_FILE_DIR" \
		"$DOWNLOAD_PATH"

	DOWNLOAD_RESULT=$?
fi

# ---------- 安装 ----------
if [ "$DOWNLOAD_RESULT" -eq 0 ] && [ -s "$DASH_FILE_DIR" ]; then

	if validate_zip_archive "$DASH_FILE_DIR"; then

		rm -rf "$DASH_FILE_TMP" "$NEW_FILE_DIR" >/dev/null 2>&1

		mkdir -p "$DASH_FILE_TMP" >/dev/null 2>&1 ||
			log_unzip_error

		if extract_zip_archive "$DASH_FILE_DIR" "$DASH_FILE_TMP" &&
			validate_extracted_files "$DASH_FILE_TMP" &&
			[ -d "${DASH_FILE_TMP}/${FILE_PATH_INCLUDE}" ] &&
			[ ! -L "${DASH_FILE_TMP}/${FILE_PATH_INCLUDE}" ]; then

			mkdir -p "$NEW_FILE_DIR" >/dev/null 2>&1 ||
				log_unzip_error

			cp -rf "${DASH_FILE_TMP}/${FILE_PATH_INCLUDE}"/. \
				"$NEW_FILE_DIR" >/dev/null 2>&1 ||
				log_unzip_error

			validate_dashboard_dir "$NEW_FILE_DIR" ||
				log_unzip_error

			mkdir -p "$TARGET_PARENT_DIR" >/dev/null 2>&1 ||
				log_unzip_error

			# 再次确认当前 PID 对应的备份路径不存在，
			# 避免 mv 将目标目录嵌套进意外存在的目录。
			if path_exists "$OLD_FILE_DIR"; then
				LOG_WARN "Dashboard backup destination already exists: $OLD_FILE_DIR"
				log_unzip_error
			fi

			# 先将原面板移动到本次 OLD_FILE_DIR。
			if path_exists "$TARGET_FILE_DIR"; then
				mv "$TARGET_FILE_DIR" "$OLD_FILE_DIR" >/dev/null 2>&1 ||
					log_unzip_error
			fi

			# 再将新面板移动到正式目录。
			if mv "$NEW_FILE_DIR" "$TARGET_FILE_DIR" >/dev/null 2>&1 &&
				validate_dashboard_dir "$TARGET_FILE_DIR"; then

				# ETag 缓存失败不影响已经完成的面板安装。
				if [ -n "$DOWNLOADED_ETAG" ]; then
					if ! SAVE_ETAG_TO_CACHE \
						"$DOWNLOAD_PATH" \
						"$DOWNLOADED_ETAG" \
						"$TARGET_FILE_DIR"; then

						LOG_WARN "Control Panel【$DASH_NAME - $DASH_TYPE】Failed to save ETag cache!"
					fi
				fi

				LOG_OUT "Control Panel【$DASH_NAME - $DASH_TYPE】Download Successful!"
				exit 0

			else
				if ! restore_old_dashboard; then
					LOG_WARN "Control Panel【$DASH_NAME - $DASH_TYPE】Old dashboard recovery failed!"
				fi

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
