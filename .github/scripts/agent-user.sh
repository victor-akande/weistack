#!/usr/bin/env bash
# To be sourced: makes and removes $agent, an unprivileged OS user for an
# AI agent, as docs/service.md says. $os is linux or darwin.
# shellcheck shell=bash disable=SC2154 # agent and os are the caller's

create_agent() {
	if [[ $os == linux ]]; then
		sudo useradd -m -s /bin/bash "$agent"
	else
		sudo dscl . -create "/Users/$agent"
		sudo dscl . -create "/Users/$agent" UserShell /bin/bash
		sudo dscl . -create "/Users/$agent" UniqueID 5011
		sudo dscl . -create "/Users/$agent" PrimaryGroupID 20
		sudo dscl . -create "/Users/$agent" NFSHomeDirectory "/Users/$agent"
		sudo mkdir -p "/Users/$agent"
		sudo chown 5011:20 "/Users/$agent"
	fi
}

remove_agent() {
	if [[ $os == linux ]]; then
		sudo userdel -r "$agent" 2>/dev/null || true
	else
		sudo dscl . -delete "/Users/$agent" 2>/dev/null || true
		sudo rm -rf "/Users/$agent"
	fi
}
