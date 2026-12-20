#!/bin/sh
# Sourced from /etc/profile (0644 in the image); the shebang is for shellcheck.
# Login shells in a Home Sandbox base: the pinned Go and Node (24 unless SBX_NODE_VERSION picks 20 or 22).
# Commands run through the guest agent get the same tools from /usr/local/bin.
if [ -n "${SBX_NODE_VERSION:-}" ] && [ -x "/opt/node/$SBX_NODE_VERSION/bin/node" ]; then
  PATH="/opt/node/$SBX_NODE_VERSION/bin:$PATH"
fi
[ -d /usr/local/go/bin ] && case ":$PATH:" in *":/usr/local/go/bin:"*) ;; *) PATH="$PATH:/usr/local/go/bin" ;; esac
export PATH
