#!/bin/bash
# Checks the claims this tool makes against a real broker, in the official Docker image.
#   tests/real-broker.sh eclipse-mosquitto:2.0
# Everything runs inside a throwaway container; no port is opened on this machine.
set -u
image=$1
failed=0
dir=$(mktemp -d)
chmod 755 "$dir"  # 2.1 opens the password file as the mosquitto user, not as root
trap 'docker rm -f mq >/dev/null 2>&1; sudo rm -rf "$dir"' EXIT

ready() {  # wait until the broker has logged "running" $1 times, 5 seconds at most
  for _ in $(seq 50); do
    [ "$(docker logs mq 2>&1 | grep -c ' running')" -ge "$1" ] && return
    sleep 0.1
  done
}
passwd() {  # mosquitto_passwd in its own container: 2.1 may be stopped by a bad line
  docker run --rm -v "$dir:/mosquitto/config" --entrypoint mosquitto_passwd "$image" "$@"
  secure
}
secure() {  # the permissions the readable-secrets fix gives; 1883 is the mosquitto group in the image
  sudo chown root:1883 "$dir/passwd" && sudo chmod 640 "$dir/passwd"
}
start() {  # start "<config text>": run a fresh broker with it
  docker rm -f mq >/dev/null 2>&1
  printf "$1" | sudo tee "$dir/mosquitto.conf" >/dev/null
  docker run -d --name mq -v "$dir:/mosquitto/config" "$image" >/dev/null
  ready 1
}
login() {  # can a client publish? login <port> [mosquitto_pub options]
  local port=$1; shift
  timeout 10 docker exec mq mosquitto_pub -h 127.0.0.1 -p "$port" -t t -m x "$@" >/dev/null 2>&1 && echo yes || echo no
}
lint() {  # does mosquittolint report this check?
  sudo env "PATH=$PATH" mosquittolint --json "$dir" | grep -q "\"check\": \"$1\"" && echo yes || echo no
}
expect() {  # expect <what> <wanted> <got>
  if [ "$2" = "$3" ]; then echo "ok    $1: $3"; else echo "WRONG $1: wanted $2, got $3"; docker logs mq 2>&1 | tail -5; failed=1; fi
}

start 'listener 1883\nallow_anonymous 1\n'
expect "allow_anonymous 1 lets a stranger in" yes "$(login 1883)"
expect "  mosquittolint says so" yes "$(lint anonymous-open)"

start 'max_connections 50\nlistener 1884\nallow_anonymous true\n'
expect "max_connections before the listener line opens 1883" yes "$(login 1883)"
expect "  mosquittolint says so" yes "$(lint extra-listener)"

start 'log_type all\nlistener 1884\nallow_anonymous true\n'
expect "log_type before the listener line opens 1883" no "$(login 1883)"
expect "  mosquittolint reports it" no "$(lint extra-listener)"

sudo mkdir "$dir/conf.d"
echo 'listener 1884' | sudo tee "$dir/conf.d/a.conf" >/dev/null
echo 'max_connections 50' | sudo tee "$dir/conf.d/b.conf" >/dev/null
start 'allow_anonymous true\ninclude_dir /mosquitto/config/conf.d\n'
expect "an included file starts outside the listener of the file before" yes "$(login 1883)"
expect "  mosquittolint says so" yes "$(lint extra-listener)"

conf='listener 1883\npassword_file /mosquitto/config/passwd\n'
file=/mosquitto/config/passwd
echo 'phone:hunter2' | sudo tee "$dir/passwd" >/dev/null
passwd -b $file lamp right
sudo cp "$dir/passwd" "$dir/passwd.mixed"
start "$conf"
case $image in
  *:2.0*) expect "2.0 starts with a plain-text line, and hashed users can log in" yes "$(login 1883 -u lamp -P right)" ;;
  *) expect "2.1 starts with a plain-text line" no "$(docker inspect -f '{{.State.Running}}' mq | sed 's/true/yes/;s/false/no/')" ;;
esac
expect "plain-text user can log in" no "$(login 1883 -u phone -P hunter2)"
expect "  mosquittolint reports the plain-text user" yes "$(lint plaintext-password)"

passwd -U $file
start "$conf"
expect "after -U on a mixed file the plain-text user can log in" yes "$(login 1883 -u phone -P hunter2)"
expect "  but the hashed user is locked out" no "$(login 1883 -u lamp -P right)"

sudo cp "$dir/passwd.mixed" "$dir/passwd"
passwd -b $file phone hunter2
start "$conf"
expect "after the suggested fix the plain-text user can log in" yes "$(login 1883 -u phone -P hunter2)"
expect "  and so can the hashed user" yes "$(login 1883 -u lamp -P right)"
expect "  mosquittolint still reports it" no "$(lint plaintext-password)"

if why=$(passwd -H argon2id -b $file argon right 2>&1) && sudo grep -q argon2id "$dir/passwd"; then
  start "$conf"
  expect "argon2id user can log in" yes "$(login 1883 -u argon -P right)"
  expect "  mosquittolint calls it plain text" no "$(lint plaintext-password)"
else
  echo "skip  argon2id: this image cannot make one ($(echo "$why" | head -1))"
fi
exit $failed
