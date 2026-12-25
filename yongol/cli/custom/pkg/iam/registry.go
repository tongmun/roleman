package iam

import tm "github.com/tangine/tangine/go/pkg/tangine"

var Funcs = tm.Registry{
	"Open":      {Fn: Open, Usage: "in: {}\nout: {}\n"},
	"Close":     {Fn: Close, Usage: "in: {}\nout: {}\n"},
	"Admit":     {Fn: Admit, Usage: "in: {email: string}\nout: {email: string}\n"},
	"Page":      {Fn: Page, Usage: "in: {}\nout: {content: string, policy: string}\n"},
	"ReadState": {Fn: ReadState, Usage: "in: {email: string}\nout: {version: int64, subjects: any, roles: any, resources: any, policies: any, delegations: any, history: any}\n"},
	"SaveState": {Fn: SaveState, Usage: "in: {email: string, version: int64, subjects: any, roles: any, resources: any, policies: any, delegations: any}\nout: {version: int64, subjects: any, roles: any, resources: any, policies: any, delegations: any, history: any}\n"},
}
