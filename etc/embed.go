// Package etc holds the default configuration files shipped with
// MDShield. They are built into the binary so that 'mdshield config-update'
// can add the settings of a newer version to an existing configuration.
package etc

import _ "embed"

// MDShield is the default /etc/mdshield/mdshield.toml.
//
//go:embed mdshield.toml
var MDShield string

// Central is the default /etc/mdshield-central/central.toml.
//
//go:embed central.toml
var Central string
