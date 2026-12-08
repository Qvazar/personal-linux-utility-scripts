# personal-linux-utility-scripts
Personal utility scripts for Linux.

`setup-parental-controls.sh` configures the `children` group, PAM time
restrictions, and an authselect custom profile. Run it as root on a system
configured with authselect. It adds `pam_time.so` to the account stacks in
`system-auth` and `password-auth` and reapplies the profile on subsequent runs.
