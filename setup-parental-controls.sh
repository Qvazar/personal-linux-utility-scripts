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

# Add pam_time.so to the custom profile for time enforcement

# Add pam_time.so to system-auth (account phase) for time enforcement
if [ -f "$profile_dir/system-auth" ]; then
    if ! grep -q 'pam_time.so' "$profile_dir/system-auth"; then
        sed -i '0,/^[[:space:]]*account[[:space:]]/s//&\
account required pam_time.so/' "$profile_dir/system-auth"
    fi
fi

# Add pam_time.so to password-auth (account phase) for time enforcement
if [ -f "$profile_dir/password-auth" ]; then
    if ! grep -q "pam_time.so" "$profile_dir/password-auth"; then
        sed -i '0,/^[[:space:]]*account[[:space:]]/s//&\
account required pam_time.so/' "$profile_dir/password-auth"
    fi
fi

# Apply the custom profile with the same features as the current profile
# First check if the current profile is the parental-controls profile
if [ "$current_profile" = "custom/parental-controls" ]; then
    echo "Parental-controls profile is already active."
else
    select_cmd="authselect select custom/parental-controls"
    if [ -n "$current_features" ]; then
        for feature in $current_features; do
            select_cmd="$select_cmd --enable=$feature"
        done
    fi

    $select_cmd --force 2>/dev/null || {
        echo "Warning: Failed to apply parental-controls profile with authselect" >&2
    }
fi

