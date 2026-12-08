#!/bin/sh

set -e

if [ "$(id -u)" -ne 0 ]; then
	echo "This script must be run as root." >&2
	exit 1
fi


ALLOWED_DURATION=2h
ALLOWED_HOURS=0900-1900


# Create the children group if it doesn't exist
if ! getent group children >/dev/null; then
	groupadd children
fi

# Let the administrator choose local user accounts to add to the children group
local_users=$(awk -F: '$3 >= 1000 && $3 < 65534 { print $1 }' /etc/passwd)
if [ -n "$local_users" ]; then
    echo "Select local users to add to the children group (press Enter when done):"
    printf '%s\n' "$local_users" | awk '{ printf "  %d) %s\n", NR, $0 }'

    while :; do
        printf "User number: "
        read -r choice
        [ -z "$choice" ] && break
        case "$choice" in
            *[!0-9]*)
                echo "Enter a listed user number, or press Enter to finish." >&2
                continue
                ;;
        esac

        username=$(awk -F: -v n="$choice" '$3 >= 1000 && $3 < 65534 { users[++count] = $1 } END { if (n > 0 && n <= count) print users[n] }' /etc/passwd)
        if [ -z "$username" ]; then
            echo "No user has that number." >&2
            continue
        fi

        usermod -aG children "$username"
        echo "Added $username to the children group."
    done
else
    echo "No local user accounts available to add to the children group."
fi

# Add time restrictions for the children group in PAM time configuration
if grep -Fq '*;*;%children;' /etc/security/time.conf; then
    sed -i "s|^\\*;\\*;%children;.*$|*;*;%children;Al$ALLOWED_HOURS|" /etc/security/time.conf
else
    echo "*;*;%children;Al$ALLOWED_HOURS" | tee -a /etc/security/time.conf
fi


# Set up PAM to use pam_time.so with authselect on Bazzite KDE
# Get current profile and its features
current_info=$(authselect current 2>/dev/null) || current_info=""
current_profile=$(printf '%s\n' "$current_info" | awk -F': ' '/^Profile ID:/ { print $2; exit }')
current_features=$(printf '%s\n' "$current_info" | awk '
    /^Enabled features:/ { in_features = 1; next }
    in_features && /^- / { sub(/^- /, ""); print }
')

# Exit if no current PAM profile is found
if [ -z "$current_profile" ]; then
    echo "No current PAM profile. Is authselect configured?" >&2
    exit 1
fi

profile_dir="/etc/authselect/custom/parental-controls"

# Create custom profile based on current profile if it does not exist
if [ ! -d "$profile_dir" ]; then
    authselect create-profile parental-controls --base-on="$current_profile"
fi

# Ensure both templates exist before changing either one.
for pam_file in "$profile_dir/system-auth" "$profile_dir/password-auth"; do
    if [ ! -f "$pam_file" ] || ! grep -Eq '^[[:space:]]*-?account[[:space:]]' "$pam_file"; then
        echo "Missing PAM account rules in $pam_file." >&2
        exit 1
    fi
done

# Place an unconditional required rule before any account rule, including
# rules that can short-circuit the stack. Normalize previously inserted copies.
for pam_file in "$profile_dir/system-auth" "$profile_dir/password-auth"; do
    tmp_file=$(mktemp "$profile_dir/.pam-time.XXXXXX")
    trap 'rm -f "$tmp_file"' EXIT
    trap 'exit 1' HUP INT TERM
    cp -p "$pam_file" "$tmp_file"
    if ! awk '
        function emit(line) {
            if (line ~ /^[[:space:]]*-?account[[:space:]]/ && !inserted) {
                print "account required pam_time.so"
                inserted = 1
            }
            if (line !~ /^[[:space:]]*account[[:space:]]+required[[:space:]]+pam_time[.]so[[:space:]]*$/)
                print line
        }
        {
            # Repair the split first rule produced by the previous insertion.
            if (pending != "") {
                if ($0 ~ /^account required pam_time[.]so[[:space:]]*[^[:space:]]/) {
                    emit(pending substr($0, length("account required pam_time.so") + 1))
                    pending = ""
                    next
                }
                emit(pending)
                pending = ""
            }
            if ($0 ~ /^[[:space:]]*account[[:space:]]+$/) {
                pending = $0
                next
            }
            emit($0)
        }
        END {
            if (pending != "") emit(pending)
            if (!inserted) exit 1
        }
    ' "$pam_file" > "$tmp_file"; then
        echo "Failed to update PAM account rules in $pam_file." >&2
        exit 1
    fi
    mv -f "$tmp_file" "$pam_file"
    trap - EXIT HUP INT TERM
done

# Apply the custom profile with the same features as the current profile
# First check if the current profile is the parental-controls profile
if [ "$current_profile" = "custom/parental-controls" ]; then
    authselect apply-changes
else
    set -- select custom/parental-controls
    if [ -n "$current_features" ]; then
        for feature in $current_features; do
            set -- "$@" "--enable=$feature"
        done
    fi
    authselect "$@" --force
fi

