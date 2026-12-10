package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// gatewayClock is the clock the suggested gateway location is derived from.
// Tests replace it.
var gatewayClock = time.Now

// gatewayLocation is a Location a gateway can be created in, as the daemon
// lists it in the details of gateway_setup_required.
type gatewayLocation struct {
	Name        string `json:"name"`
	Region      string `json:"region"`
	City        string `json:"city"`
	CityCode    string `json:"city_code"`
	CountryCode string `json:"country_code"`
	Latitude    string `json:"latitude"`
	Longitude   string `json:"longitude"`
}

// gatewayDetails are the details of gateway_setup_required and
// gateway_location_not_found, and of gateway_provisioning (Gateway only).
type gatewayDetails struct {
	Network   string            `json:"network"`
	Gateway   string            `json:"gateway"`
	Locations []gatewayLocation `json:"locations"`
}

func parseGatewayDetails(raw json.RawMessage) gatewayDetails {
	var details gatewayDetails
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &details)
	}
	slices.SortFunc(details.Locations, func(a, b gatewayLocation) int { return strings.Compare(a.Name, b.Name) })
	return details
}

// suggestLocation returns the name of the location to offer as the default:
// the one whose longitude is closest to the longitude the machine's UTC
// offset implies (offset hours times 15 degrees), by the shorter way around
// the globe. It makes no network call. Locations whose longitude is missing
// or not a number in [-180, 180] are not compared; with none left, and for a
// tie, the first by name wins. It returns "" for no locations.
//
// now carries the zone, so a test fixes the offset with time.FixedZone.
func suggestLocation(locations []gatewayLocation, now time.Time) string {
	sorted := slices.Clone(locations)
	slices.SortFunc(sorted, func(a, b gatewayLocation) int { return strings.Compare(a.Name, b.Name) })
	if len(sorted) == 0 {
		return ""
	}
	_, offset := now.Zone()
	target := float64(offset) / 3600 * 15
	best, bestDistance := sorted[0].Name, math.Inf(1)
	for _, l := range sorted {
		longitude, err := strconv.ParseFloat(strings.TrimSpace(l.Longitude), 64)
		if err != nil || math.IsNaN(longitude) || longitude < -180 || longitude > 180 {
			continue
		}
		distance := math.Abs(longitude - target)
		if distance > 180 {
			distance = 360 - distance
		}
		if distance < bestDistance {
			best, bestDistance = l.Name, distance
		}
	}
	return best
}

// describeLocation is "city, COUNTRY" for the parts the Location has.
func describeLocation(l gatewayLocation) string {
	var parts []string
	if l.City != "" {
		parts = append(parts, l.City)
	}
	if l.CountryCode != "" {
		parts = append(parts, strings.ToUpper(l.CountryCode))
	}
	return strings.Join(parts, ", ")
}

func locationLine(l gatewayLocation) string {
	if d := describeLocation(l); d != "" {
		return l.Name + "  " + d
	}
	return l.Name
}

// gatewayQuotaNote is what the user needs to know before agreeing.
const gatewayQuotaNote = "Creating one counts against the project's gateway quota, and every device connected to the project can use it."

// codedError is an error whose text is the plugin's own and that still
// carries the daemon's response, so `--output json` reports its code.
type codedError struct {
	message string
	cause   error
}

func (e *codedError) Error() string { return e.message }
func (e *codedError) Unwrap() error { return e.cause }

// gatewaySetupError is what a join that may not ask says when the project
// has no gateway: the flag that gives consent and the locations to pick from.
func gatewaySetupError(cause error, projectID, network string, details gatewayDetails, fallback string) error {
	if details.Network != "" {
		network = details.Network
	}
	if len(details.Locations) == 0 {
		return &codedError{message: fallback, cause: cause}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "The project has no gateway for network %q.\n%s\n", network, gatewayQuotaNote)
	fmt.Fprintln(&b, "To create one, join again with --gateway-location NAME, using one of these locations:")
	for _, l := range details.Locations {
		fmt.Fprintf(&b, "  %s\n", locationLine(l))
	}
	fmt.Fprintf(&b, "For example: %s", joinCommand(projectID, network, " --gateway-location "+shellArg(suggestLocation(details.Locations, gatewayClock()))))
	return &codedError{message: b.String(), cause: cause}
}

// gatewayProvisioningError says the gateway is being set up and the exact
// command that continues the join.
func gatewayProvisioningError(cause error, projectID, network string, details gatewayDetails) error {
	if details.Network != "" {
		network = details.Network
	}
	what := "The gateway"
	if details.Gateway != "" {
		what = "Gateway " + details.Gateway
	}
	return &codedError{cause: cause, message: fmt.Sprintf(
		"%s for network %q is being set up. This can take a few minutes.\nRun the same command again to continue where it left off:\n  %s",
		what, network, joinCommand(projectID, network, ""))}
}

// joinCommand is the command that joins network in the project, with extra
// flags.
func joinCommand(projectID, network, extra string) string {
	command := "datumctl connect join " + shellArg(network) + extra
	if projectID != "" && projectID != currentProject() {
		command += fmt.Sprintf(" --project %q", projectID)
	}
	return command
}

// askGatewayLocation explains what creating a gateway means and asks the user
// to choose a location or cancel. It is used only where the join may prompt.
// One location is a yes or no question; several are a list with a suggested
// default that an empty answer takes.
func askGatewayLocation(cmd *cobra.Command, network string, locations []gatewayLocation) (string, error) {
	out := cmd.ErrOrStderr()
	fmt.Fprintf(out, "\nThe project has no gateway for network %q, so devices cannot connect to it yet.\n", network)
	fmt.Fprintln(out, gatewayQuotaNote)
	fmt.Fprintln(out, "Leaving the network later does not delete it.")
	if len(locations) == 1 {
		l := locations[0]
		if err := confirmSetup(cmd, fmt.Sprintf("Create a gateway in %s?", locationLine(l))); err != nil {
			return "", err
		}
		return l.Name, nil
	}
	suggested := suggestLocation(locations, gatewayClock())
	fmt.Fprintln(out, "\nLocations:")
	for i, l := range locations {
		mark := ""
		if l.Name == suggested {
			mark = "  (suggested)"
		}
		fmt.Fprintf(out, "  %d. %s%s\n", i+1, locationLine(l), mark)
	}
	for range 3 {
		fmt.Fprintf(out, "Create the gateway in which location? Number or name, Enter for %s, q to cancel: ", suggested)
		line, err := readAnswer(cmd)
		if err != nil {
			return "", errors.New("gateway setup cancelled; nothing was created")
		}
		answer := strings.TrimSpace(line)
		switch strings.ToLower(answer) {
		case "":
			return suggested, nil
		case "q", "quit", "n", "no", "cancel":
			return "", errors.New("gateway setup cancelled; nothing was created")
		}
		if n, err := strconv.Atoi(answer); err == nil && n >= 1 && n <= len(locations) {
			return locations[n-1].Name, nil
		}
		if i := slices.IndexFunc(locations, func(l gatewayLocation) bool { return l.Name == answer }); i >= 0 {
			return locations[i].Name, nil
		}
		fmt.Fprintf(out, "%q is not one of the locations.\n", answer)
	}
	return "", errors.New("gateway setup cancelled; no location was chosen and nothing was created")
}
