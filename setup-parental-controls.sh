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
	if ! groupadd children; then
		echo "Failed to create children group" >&2
		exit 1
	fi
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
        if [ $? -eq 0 ]; then
            echo "Added $username to the children group."
        else
            echo "Failed to add $username to the children group." >&2
        fi
    done
else
    echo "No local user accounts available to add to the children group."
fi


##### BEGIN /etc/security/time.conf ######

# Add time restrictions for the children group in PAM time configuration
if grep -Fq '*;*;%children;' /etc/security/time.conf; then
    sed -i "s|^\\*;\\*;%children;.*$|*;*;%children;Al$ALLOWED_HOURS|" /etc/security/time.conf
else
    echo "*;*;%children;Al$ALLOWED_HOURS" | tee -a /etc/security/time.conf
fi

##### END /etc/security/time.conf ######


##### BEGIN PAM profile for parental controls ######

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
	if ! authselect create-profile parental-controls --base-on="$current_profile"; then
		echo "Failed to create parental-controls profile" >&2
		exit 1
	fi
fi

# Add pam_time.so to the custom profile for time enforcement

# Helper function to insert pam_time after last account line
insert_pam_time_after_account() {
    local file="$1"
    awk '
    /^[[:space:]]*account[[:space:]]/ { last_account = NR }
    END {
        if (last_account > 0) {
            line_num = 0
            while ((getline line < "'"$file"'") > 0) {
                line_num++
                print line
                if (line_num == last_account) {
                    print "account     required                                     pam_time.so"
                }
            }
            close("'"$file"'")
        }
    }
    ' "$file" > "$file.tmp" && mv "$file.tmp" "$file"
}

# Add pam_time.so to system-auth (account phase) for time enforcement
if [ -f "$profile_dir/system-auth" ]; then
    if ! grep -q 'pam_time.so' "$profile_dir/system-auth"; then
        insert_pam_time_after_account "$profile_dir/system-auth"
    fi
fi

# Add pam_time.so to password-auth (account phase) for time enforcement
if [ -f "$profile_dir/password-auth" ]; then
    if ! grep -q "pam_time.so" "$profile_dir/password-auth"; then
        insert_pam_time_after_account "$profile_dir/password-auth"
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

##### END PAM profile for parental controls ######



# Write configuration file for parental controls
mkdir -p /etc/parental-controls
cat > /etc/parental-controls/config << EOF
ALLOWED_HOURS=$ALLOWED_HOURS
EOF

chmod 644 /etc/parental-controls/config
echo "Configuration saved to /etc/parental-controls/config"


### BEGIN session lock service for parental controls ###
# Create the session lock script
mkdir -p /usr/local/bin
cat > /usr/local/bin/parental-control-session-lock.sh << 'EOF'
#!/bin/sh

# Read configuration
if [ -f /etc/parental-controls/config ]; then
    . /etc/parental-controls/config
else
    echo "Error: /etc/parental-controls/config not found" >&2
    exit 1
fi

check_time_allowed() {
    local start_hour="${ALLOWED_HOURS%-*}"
    local end_hour="${ALLOWED_HOURS#*-}"
    local current_hour=$(date +%H)
    
    # Extract last 2 digits (the hour portion) to handle times like 0900
    start_hour="${start_hour: -2}"
    end_hour="${end_hour: -2}"
    
    [ "$current_hour" -ge "$start_hour" ] && [ "$current_hour" -lt "$end_hour" ]
}

lock_sessions() {
    local members
    members=\$(getent group children | cut -d: -f4)

    loginctl list-sessions -j | jq -r --arg members "\$members" '(\$members | split(",")) as \$m | .[] | select(.class == "user" and .seat != null and .seat != "" and (.user as \$u | \$m | index(\$u))) | .session' | while read -r session; do
        loginctl lock-session "\$session" 2>/dev/null && echo "Locked session \$session"
    done
}

if ! check_time_allowed; then
    lock_sessions
fi
EOF

chmod +x /usr/local/bin/parental-control-session-lock.sh

# Create systemd system service
mkdir -p /etc/systemd/system
cat > /etc/systemd/system/parental-control-session-lock.service << 'EOF'
[Unit]
Description=Lock sessions outside allowed hours
After=systemd-logind.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/parental-control-session-lock.sh
EOF

# Create systemd system timer (runs every minute for all children users)
cat > /etc/systemd/system/parental-control-session-lock.timer << 'EOF'
[Unit]
Description=Lock sessions if outside allowed hours

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now parental-control-session-lock.timer

echo "Created parental control session lock service and timer (system-wide)."
echo "Timer is now active and will automatically lock children sessions outside allowed hours."
### END session lock service for parental controls ###

### BEGIN PAM update service for parental controls ###
# Create script to update PAM configuration when config changes
cat > /usr/local/bin/parental-control-update-pam.sh << 'EOF'
#!/bin/sh

# Read configuration
if [ -f /etc/parental-controls/config ]; then
    . /etc/parental-controls/config
else
    echo "Error: /etc/parental-controls/config not found" >&2
    exit 1
fi

# Update /etc/security/time.conf with new ALLOWED_HOURS
if grep -Fq '*;*;%children;' /etc/security/time.conf; then
    sed -i "s|^\\*;\\*;%children;.*$|*;*;%children;Al$ALLOWED_HOURS|" /etc/security/time.conf
    echo "Updated /etc/security/time.conf with ALLOWED_HOURS=$ALLOWED_HOURS"
else
    echo "*;*;%children;Al$ALLOWED_HOURS" | tee -a /etc/security/time.conf
    echo "Added ALLOWED_HOURS=$ALLOWED_HOURS to /etc/security/time.conf"
fi
EOF

chmod +x /usr/local/bin/parental-control-update-pam.sh

# Create systemd service to update PAM config
cat > /etc/systemd/system/parental-control-update-pam.service << 'EOF'
[Unit]
Description=Update PAM configuration from parental controls config
After=systemd-logind.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/parental-control-update-pam.sh
EOF

# Create systemd path unit to watch config file
cat > /etc/systemd/system/parental-control-update-pam.path << 'EOF'
[Unit]
Description=Watch parental controls config file for changes
PartOf=parental-control-update-pam.service

[Path]
PathModified=/etc/parental-controls/config
Unit=parental-control-update-pam.service

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now parental-control-update-pam.path

echo "Created PAM configuration update service and path unit."
echo "PAM config will automatically update when /etc/parental-controls/config is changed."
### END PAM update service for parental controls ###

