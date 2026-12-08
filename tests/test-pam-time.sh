#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
mkdir -p "$test_dir/bin" "$test_dir/custom/parental-controls"
profile_dir="$test_dir/custom/parental-controls"
export test_dir
PATH="$test_dir/bin:$PATH"
export PATH

cat > "$test_dir/bin/id" <<'EOF'
#!/bin/sh
echo 0
EOF
cat > "$test_dir/bin/getent" <<'EOF'
#!/bin/sh
exit 0
EOF
cat > "$test_dir/bin/authselect" <<'EOF'
#!/bin/sh
if [ "$1" = current ]; then
    printf 'Profile ID: %s\nEnabled features:\n- with-faillock\n- with-mkhomedir\n' "$TEST_PROFILE"
else
    printf '%s\n' "$*" >> "$test_dir/authselect.log"
    [ "${TEST_FAIL:-}" != "$1" ]
fi
EOF
chmod +x "$test_dir/bin/id" "$test_dir/bin/getent" "$test_dir/bin/authselect"
sed -e "s|/etc/passwd|$test_dir/passwd|g" \
    -e "s|/etc/security/time.conf|$test_dir/time.conf|g" \
    -e "s|/etc/authselect/custom/parental-controls|$profile_dir|g" \
    "$repo_dir/setup-parental-controls.sh" > "$test_dir/setup.sh"
: > "$test_dir/passwd"
: > "$test_dir/time.conf"

cat > "$profile_dir/system-auth" <<'EOF'
# account required pam_time.so
auth required pam_unix.so
account   sufficient pam_localuser.so
account required pam_time.so
account required pam_unix.so
EOF
cat > "$profile_dir/password-auth" <<'EOF'
auth required pam_unix.so
EOF
printf 'account \n' >> "$profile_dir/password-auth"
cat >> "$profile_dir/password-auth" <<'EOF'
account required pam_time.so    required pam_unix.so
-account [success=done default=ignore] pam_other.so
EOF
cat > "$test_dir/expected-system" <<'EOF'
# account required pam_time.so
auth required pam_unix.so
account required pam_time.so
account   sufficient pam_localuser.so
account required pam_unix.so
EOF
cat > "$test_dir/expected-password" <<'EOF'
auth required pam_unix.so
account required pam_time.so
account     required pam_unix.so
-account [success=done default=ignore] pam_other.so
EOF

TEST_PROFILE=sssd
export TEST_PROFILE
sh "$test_dir/setup.sh" > /dev/null
cmp "$test_dir/expected-system" "$profile_dir/system-auth"
cmp "$test_dir/expected-password" "$profile_dir/password-auth"
grep -Fxq 'select custom/parental-controls --enable=with-faillock --enable=with-mkhomedir --force' "$test_dir/authselect.log"

TEST_PROFILE=custom/parental-controls
export TEST_PROFILE
sh "$test_dir/setup.sh" > /dev/null
cmp "$test_dir/expected-system" "$profile_dir/system-auth"
cmp "$test_dir/expected-password" "$profile_dir/password-auth"
grep -Fxq 'apply-changes' "$test_dir/authselect.log"

printf '%s\n' 'auth required pam_unix.so' > "$profile_dir/password-auth"
if sh "$test_dir/setup.sh" > /dev/null 2>&1; then
    echo "Expected a missing account stack to fail" >&2
    exit 1
fi
cmp "$test_dir/expected-system" "$profile_dir/system-auth"

rm "$profile_dir/password-auth"
if sh "$test_dir/setup.sh" > /dev/null 2>&1; then
    echo "Expected a missing PAM template to fail" >&2
    exit 1
fi
cmp "$test_dir/expected-system" "$profile_dir/system-auth"

cp "$test_dir/expected-password" "$profile_dir/password-auth"
TEST_FAIL=apply-changes
export TEST_FAIL
if sh "$test_dir/setup.sh" > /dev/null 2>&1; then
    echo "Expected an authselect failure to be reported" >&2
    exit 1
fi

TEST_PROFILE=sssd
TEST_FAIL=select
export TEST_PROFILE TEST_FAIL
if sh "$test_dir/setup.sh" > /dev/null 2>&1; then
    echo "Expected an authselect selection failure to be reported" >&2
    exit 1
fi

echo "PAM time setup tests passed."
