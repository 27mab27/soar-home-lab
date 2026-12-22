#!/bin/bash
# Reads what the FortiGate presents in a TLS handshake. Sends no application data.
O=/usr/local/opt/openssl@3/bin/openssl
D=<scratch>
cd "$D" || exit 1
"$O" s_client -connect 192.168.64.4:443 -servername fgt.lab.internal -showcerts </dev/null >handshake.txt 2>/dev/null
n=$(grep -c 'BEGIN CERTIFICATE' handshake.txt)
echo "certificates sent by the FortiGate in the handshake: $n"
grep -E '^ *[0-9] s:|^ *i:|a:PKEY' handshake.txt | sed -E 's/F?G?VMEV[A-Z0-9_]+/<serial>/g'
awk '/BEGIN CERTIFICATE/{n++} n==1{print} /END CERTIFICATE/{if(n==1) exit}' handshake.txt >gui.pem
echo "Fortinet_GUI_Server (presented):"
"$O" x509 -in gui.pem -noout -fingerprint -sha256
"$O" x509 -in gui.pem -noout -text >gui.txt
grep -E 'Signature Algorithm|Public Key Algorithm|Public-Key:|Not Before' gui.txt | sort -u
sigbytes=$(awk '/Signature Value:/{f=1;next} f&&/^ +[0-9a-f:]+$/{gsub(/[ :]/,"");s=s $0} END{print length(s)/2}' gui.txt)
echo "signature length: $((sigbytes * 8)) bits (for an RSA signature this equals the issuing CA's key size)"
rm -f handshake.txt gui.pem gui.txt
