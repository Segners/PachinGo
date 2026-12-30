package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/Segners/PachinGo/internal/helper"
)

var version = "dev"

func main() {
	// Internal detached delayed-reboot child spawned by `pachingo-helper reboot`.
	if len(os.Args) == 2 && os.Args[1] == helper.DelayedRebootArg {
		if err := helper.ExecuteDelayedReboot(); err != nil {
			os.Exit(1)
		}
		return
	}

	inv, err := helper.ParseInvocation(os.Args[1:], os.Getenv("SSH_ORIGINAL_COMMAND"))
	if err != nil {
		_, _ = fmt.Fprintf(os.Stdout, "%s %s\n", helper.ErrPrefix, err.Error())
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()

	resp := helper.Execute(ctx, inv, version, os.Stdout)
	encoded, mErr := json.Marshal(resp)
	if mErr != nil {
		_, _ = fmt.Fprintf(os.Stdout, "%s %s\n", helper.ErrPrefix, mErr.Error())
		os.Exit(1)
	}
	_, _ = fmt.Fprintf(os.Stdout, "%s%s\n", helper.JSONPrefix, string(encoded))
	if !resp.OK {
		os.Exit(1)
	}
}
