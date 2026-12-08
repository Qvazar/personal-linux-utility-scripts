#!/bin/sh

echo "*;*;%children;Al0800-2000" | tee -a /etc/security/time.conf

# TODO Set up PAM to use pam_time.so with authselect
