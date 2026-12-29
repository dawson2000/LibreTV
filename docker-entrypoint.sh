#!/bin/sh
set -eu

has_unsafe_chars() {
  value="$1"
  cleaned="$(printf '%s' "$value" | LC_ALL=C tr -d '[:space:][:cntrl:]')"
  [ "$cleaned" != "$value" ]
}

percent_decode() {
  input="$1"
  case "$input" in
    *%*) ;;
    *)
      printf '%s' "$input"
      return 0
      ;;
  esac

  out=""
  rem="$input"
  while [ -n "$rem" ]; do
    case "$rem" in
      %*)
        prefix=""
        rest_after="${rem#%}"
        ;;
      *%*)
        prefix="${rem%%\%*}"
        rest_after="${rem#*\%}"
        ;;
      *)
        out="${out}${rem}"
        break
        ;;
    esac
    out="${out}${prefix}"

    if [ "${#rest_after}" -ge 2 ]; then
      c1="${rest_after%"${rest_after#?}"}"
      tail1="${rest_after#?}"
      c2="${tail1%"${tail1#?}"}"
      hex="${c1}${c2}"
      case "$hex" in
        [0-9A-Fa-f][0-9A-Fa-f])
          # 拒绝解码出 NUL、控制字符或空白（防 proxychains.conf 配置注入）
          case "$hex" in
            0[0-9A-Fa-f]|1[0-9A-Fa-f]|20|7[fF])
              return 1
              ;;
          esac
          oct="$(printf '%03o' "$((0x$hex))")"
          ch="$(printf "\\$oct")"
          out="${out}${ch}"
          rem="${tail1#?}"
          continue
          ;;
      esac
    fi
    out="${out}%"
    rem="$rest_after"
  done
  printf '%s' "$out"
}

if [ -n "${PROXY_URL:-}" ]; then
  if has_unsafe_chars "$PROXY_URL"; then
    echo "Invalid PROXY_URL" >&2
    exit 1
  fi

  case "$PROXY_URL" in
    *://*) ;;
    *)
      echo "Invalid PROXY_URL, expected protocol://[user:pass@]host:port" >&2
      exit 1
      ;;
  esac

  protocol="$(printf '%s' "${PROXY_URL%%://*}" | LC_ALL=C tr 'A-Z' 'a-z')"
  case "$protocol" in
    http|socks4|socks5) ;;
    *)
      echo "Unsupported PROXY_URL protocol" >&2
      exit 1
      ;;
  esac

  rest="${PROXY_URL#*://}"

  # 支持密码中直接包含 / ? # @，同时兼容 host:port 后的可选 /path?query#frag
  case "$rest" in
    *@*)
      prefix_cand="${rest%@*}"
      suffix_cand="${rest##*@}"
      hostport_cand="${suffix_cand%%[/?#]*}"
      case "$hostport_cand" in
        *:*)
          userinfo="$prefix_cand"
          hostport="$hostport_cand"
          ;;
        *)
          authority="${rest%%[/?#]*}"
          case "$authority" in
            *@*)
              userinfo="${authority%@*}"
              hostport="${authority##*@}"
              ;;
            *)
              userinfo=""
              hostport="$authority"
              ;;
          esac
          ;;
      esac
      ;;
    *)
      userinfo=""
      hostport="${rest%%[/?#]*}"
      ;;
  esac

  proxy_user=""
  proxy_pass=""
  if [ -n "$userinfo" ]; then
    case "$userinfo" in
      *:*)
        proxy_user="${userinfo%%:*}"
        proxy_pass="${userinfo#*:}"
        ;;
      *)
        proxy_user="$userinfo"
        ;;
    esac
    if ! proxy_user="$(percent_decode "$proxy_user")" || ! proxy_pass="$(percent_decode "$proxy_pass")"; then
      echo "Invalid PROXY_URL credentials" >&2
      exit 1
    fi
    if has_unsafe_chars "$proxy_user" || has_unsafe_chars "$proxy_pass"; then
      echo "Invalid PROXY_URL credentials" >&2
      exit 1
    fi
  fi

  case "$hostport" in
    \[*\]:*)
      host="${hostport%%]:*}"
      host="${host#\[}"
      port="${hostport##*]:}"
      ;;
    \[*\])
      host=""
      port=""
      ;;
    *:*)
      host="${hostport%:*}"
      port="${hostport##*:}"
      case "$host" in
        *:*)
          host=""
          port=""
          ;;
      esac
      ;;
    *)
      host=""
      port=""
      ;;
  esac

  if [ -z "$host" ] || [ -z "$port" ] || has_unsafe_chars "$host"; then
    echo "Invalid PROXY_URL, expected protocol://[user:pass@]host:port" >&2
    exit 1
  fi

  case "$host" in
    *'['*|*']'*|*'/'*|*'@'*)
      echo "Invalid PROXY_URL host" >&2
      exit 1
      ;;
  esac

  case "$port" in
    ''|*[!0-9]*)
      echo "Invalid PROXY_URL port" >&2
      exit 1
      ;;
  esac

  if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    echo "Invalid PROXY_URL port" >&2
    exit 1
  fi

  proxy_entry="$protocol $host $port"
  if [ -n "$proxy_user" ] && [ -n "$proxy_pass" ]; then
    proxy_entry="$proxy_entry $proxy_user $proxy_pass"
  elif [ -n "$proxy_user" ]; then
    proxy_entry="$proxy_entry $proxy_user"
  fi

  conf="/tmp/proxychains.conf"
  rm -f "$conf"
  old_umask="$(umask)"
  umask 077
  {
    printf '%s\n' "strict_chain"
    printf '%s\n' "proxy_dns"
    printf '%s\n' "remote_dns_subnet 224"
    printf '%s\n' "tcp_read_time_out 15000"
    printf '%s\n' "tcp_connect_time_out 8000"
    printf '%s\n' "localnet 127.0.0.0/255.0.0.0"
    printf '%s\n' "localnet ::1/128"
    printf '%s\n' "[ProxyList]"
    printf '%s\n' "$proxy_entry"
  } > "$conf"
  umask "$old_umask"

  exec proxychains4 -q -f "$conf" node server.mjs
fi

exec node server.mjs
