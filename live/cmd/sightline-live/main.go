// Command sightline-live is sightline with the opt-in live read. Without --live it behaves exactly
// like sightline and makes no AWS call. With --live it reads the account (get and describe calls
// only) to resolve hops the plan leaves unknown, and sends resource ids to the AWS API. The plan
// file is never uploaded.
package main

import (
	"os"

	"github.com/gutehall/Sightline/internal/cli"
	"github.com/gutehall/Sightline/live/awsapi"
)

func main() {
	cli.LiveAPI = awsapi.New
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
