# shellcheck shell=sh
# Shared helpers for the reference fix scripts. Sourced, not executed.
#
# These scripts delete accounts and files. They refuse to run anywhere except
# a Bluefire practice VM/container (marked by /etc/bluefire-practice-vm).
[ -e /etc/bluefire-practice-vm ] || { echo "not a Bluefire practice machine; refusing to run" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive

# answer N TEXT: type an answer into Forensics Question N on the (you) desktop
answer() {
  f="/home/$YOU/Desktop/Forensics Question $1.txt"
  [ -f "$f" ] && printf 'ANSWER: %s\n' "$2" >> "$f"
}

# drop every regular account (UID >= 1000) that is not in $AUTH
remove_unauthorized_users() {
  for u in $(awk -F: '$3>=1000 && $3<60000 {print $1}' /etc/passwd); do
    case " $AUTH " in *" $u "*) ;; *) deluser --quiet --remove-home "$u" 2>/dev/null || userdel -f "$u" ;; esac
  done
}

# remove UID 0 accounts other than root (userdel refuses them)
remove_uid0_aliases() {
  for u in $(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd); do
    sed -i "/^$u:/d" /etc/passwd /etc/shadow
  done
}

# only $ADMINS may be in the sudo group
fix_admins() {
  for u in $(getent group sudo | cut -d: -f4 | tr , ' '); do
    case " $ADMINS " in *" $u "*) ;; *) gpasswd -d "$u" sudo >/dev/null ;; esac
  done
}

set_password() { echo "$1:$2" | chpasswd; }

# sshd KEY VALUE
sshd() { sed -i -E "s/^\s*$1\s.*/$1 $2/I" /etc/ssh/sshd_config; grep -qiE "^\s*$1\s" /etc/ssh/sshd_config || sed -i "1i $1 $2" /etc/ssh/sshd_config; }

# sysctl_set KEY VALUE
sysctl_set() {
  sed -i -E "/^\s*$(echo "$1" | sed 's/\./\\./g')\s*=/d" /etc/sysctl.conf
  echo "$1 = $2" >> /etc/sysctl.conf
  sysctl -w "$1=$2" >/dev/null 2>&1 || true
}

# kv FILE KEY VALUE  (key=value files such as vsftpd.conf)
kv() { if grep -qE "^\s*$2\s*=" "$1"; then sed -i -E "s|^\s*$2\s*=.*|$2=$3|" "$1"; else echo "$2=$3" >> "$1"; fi; }

# drop_lines PATTERN FILE...  delete matching lines
drop_lines() { p=$1; shift; for f in "$@"; do [ -f "$f" ] && sed -i "/$p/d" "$f"; done; }

purge() { apt-get -y -q purge "$@" >/dev/null 2>&1 || true; }

remove_media_in_homes() {
  for h in /home/*; do
    [ -d "$h" ] && find "$h" -xdev -type f \( -name '*.mp3' -o -name '*.mp4' -o -name '*.avi' -o -name '*.ogg' \) -exec unlink {} \;
  done
}

enable_faillock() {
  f=/etc/pam.d/common-auth
  grep -q pam_faillock.so $f || {
    sed -i '0,/pam_unix.so/s//pam_unix.so/' $f
    sed -i '1i auth\trequired\t\t\tpam_faillock.so preauth' $f
    printf 'auth\t[default=die]\t\t\tpam_faillock.so authfail\nauth\tsufficient\t\t\tpam_faillock.so authsucc\n' >> $f
  }
  sed -i -E '/^\s*#?\s*deny\s*=/d' /etc/security/faillock.conf 2>/dev/null
  echo 'deny = 5' >> /etc/security/faillock.conf
}

pam_remember() { grep -q 'remember=' /etc/pam.d/common-password || sed -i -E '/pam_unix\.so/ s/$/ remember=5/' /etc/pam.d/common-password; }
pam_no_nullok() { sed -i -E 's/\s+nullok(_secure)?//' /etc/pam.d/common-auth; }
pwq() { sed -i -E "/^\s*#?\s*$1\s*=/d" /etc/security/pwquality.conf; echo "$1 = $2" >> /etc/security/pwquality.conf; }
login_defs() { sed -i -E "s/^$1\s.*/$1\t$2/" /etc/login.defs; }
