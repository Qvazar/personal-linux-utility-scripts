#!/bin/sh

#ALLOWED_DURATION=2h
ALLOWED_HOURS=0900-1900
SESSION_LOCK_COMMAND=lock-session



set -e

if [ "$(id -u)" -ne 0 ]; then
	echo "This script must be run as root." >&2
	exit 1
fi


# Write configuration file for parental controls
mkdir -p /etc/parental-controls
cat > /etc/parental-controls/config << EOF
ALLOWED_HOURS=$ALLOWED_HOURS
SESSION_LOCK_COMMAND=$SESSION_LOCK_COMMAND
EOF

chmod 644 /etc/parental-controls/config
echo "Configuration saved to /etc/parental-controls/config"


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

# Add time restrictions for all users in PAM time configuration. Group filtering will happen in authselect
if grep -q '^kde;\*;\*;' /etc/security/time.conf; then
    sed -i "s|^kde;\*;\*;.*$|kde;\*;\*;Al$ALLOWED_HOURS|" /etc/security/time.conf
else
    echo "kde;*;*;Al$ALLOWED_HOURS" >> /etc/security/time.conf
fi

##### END /etc/security/time.conf ######


##### BEGIN PAM profile for parental controls ######

# Set up PAM to use pam_time.so with authselect on Bazzite KDE logins
# Add pam_time.so to the KDE PAM configuration for time enforcement

# Copy files from the immutable boot image to /etc/pam.d if they don't already exist there
cp -u /usr/lib/pam.d/plasmalogin /usr/lib/pam.d/plasmalogin-autologin /etc/pam.d/

# Add pam_succeed_if.so and pam_time.so to KDE PAM configuration for parental controls
for pam_file in /etc/pam.d/kde /etc/pam.d/plasmalogin /etc/pam.d/plasmalogin-autologin; do
    if ! grep -q 'BEGIN Parental controls' "$pam_file"; then
        echo "Adding parental controls to $pam_file"
        awk '
        /^[[:space:]]*account[[:space:]]+include/ && !inserted {
            print "# BEGIN Parental controls"
            print "account     [success=1 default=ignore] pam_succeed_if.so user notingroup children"
            print "account     required                   pam_time.so"
            print "# END Parental controls"
            inserted = 1
        }
        { print }
        ' "$pam_file" > "$pam_file.tmp" && mv "$pam_file.tmp" "$pam_file"
    fi
done

##### END PAM profile for parental controls ######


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
    local start_time="${ALLOWED_HOURS%-*}"
    local end_time="${ALLOWED_HOURS#*-}"
    local current_time=$(date +%H%M)

    [ "$current_time" -ge "$start_time" ] && [ "$current_time" -lt "$end_time" ]
}

lock_sessions() {
    local members
    members=$(getent group children | cut -d: -f4)

    loginctl list-sessions -j | jq -r --arg members "$members" '($members | split(",")) as $m | .[] | select(.class == "user" and .seat != null and .seat != "" and (.user as $u | $m | index($u))) | .session' | while read -r session; do
        if [ "$(loginctl show-session "$session" -p LockedHint --value)" = "no" ]; then
            loginctl "${SESSION_LOCK_COMMAND:-lock-session}" "$session" && echo "Sent ${SESSION_LOCK_COMMAND:-lock-session} to $session"
        fi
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
if grep -Fq 'kde;*;*;' /etc/security/time.conf; then
    sed -i "s|^kde;\\*;\\*;.*$|kde;*;*;Al$ALLOWED_HOURS|" /etc/security/time.conf
    echo "Updated /etc/security/time.conf with ALLOWED_HOURS=$ALLOWED_HOURS"
else
    echo "kde;*;*;Al$ALLOWED_HOURS" | tee -a /etc/security/time.conf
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

