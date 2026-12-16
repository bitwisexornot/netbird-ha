#!/bin/sh

export PATH=$PATH:/usr/local/bin

# check if netbranch is installed
NB_BIN=$(which netbranch)
if [ -z "$NB_BIN" ]
then
  exit 0
fi
# start netbranch daemon service
echo "netbranch daemon service still running. You can uninstall it by running: "
echo "sudo netbranch service stop"
echo "sudo netbranch service uninstall"
