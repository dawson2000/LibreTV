#!/bin/sh
set -eu

has_unsafe_chars() {
  value="$1"
  cleaned="$(printf '%s' "$value" | LC_ALL=C tr -d '[:space:][:cntrl:]')"
  [ "$cleaned" != "$value" ]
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
  old_umask="$(umask)"
  umask 077
  {
    echo "strict_chain"
    echo "proxy_dns"
    echo "remote_dns_subnet 224"
    echo "tcp_read_time_out 15000"
    echo "tcp_connect_time_out 8000"
    echo "localnet 127.0.0.0/255.0.0.0"
    echo "localnet ::1/128"
    echo "[ProxyList]"
    echo "$proxy_entry"
  } > "$conf"
  umask "$old_umask"

  exec proxychains4 -q -f "$conf" node server.mjs
fi

exec node server.mjs
