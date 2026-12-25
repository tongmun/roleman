package iam

import _ "embed"

//go:embed ui.html
var consoleHTML string

func pageHTML() string { return consoleHTML }
