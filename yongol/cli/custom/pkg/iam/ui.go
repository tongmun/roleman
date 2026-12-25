package iam

import (
	_ "embed"

	"github.com/tongmun/tongmun/go/pkg/ui"
)

//go:embed ui.html
var consoleTemplate string

var consoleHTML = ui.Render(consoleTemplate)

func pageHTML() string { return consoleHTML }
