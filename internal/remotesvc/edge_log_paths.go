package remotesvc

import "strings"

// Edge log locations. Current edges keep every log under edgeLogRoot; older
// installs still use the per-component paths, so readers try the current
// directory first and fall back to the legacy one.
const (
	edgeLogRoot = "/usr/local/share/dorian/logs"

	spartaHourlyLogDir       = edgeLogRoot + "/sparta"
	spartaHourlyLogDirLegacy = "/usr/local/share/dorian/sparta/logs"
	spartaLatestLogPath      = spartaHourlyLogDir + "/latest.log"
	spartaLatestLogLegacy    = spartaHourlyLogDirLegacy + "/latest.log"
	spartaAttackLogDir       = spartaHourlyLogDir + "/attacks"
	spartaAttackLogDirShare  = spartaHourlyLogDirLegacy + "/attacks"
	spartaAttackLogDirVarLog = "/var/log/sparta/attacks"

	athensAccessLogDir       = edgeLogRoot + "/athens/access"
	athensAccessLogDirLegacy = "/usr/local/share/dorian/athens/nginx/logs/access"
	athensErrorLogPath       = edgeLogRoot + "/athens/athens_error.log"
	athensErrorLogLegacy     = "/usr/local/share/dorian/athens/nginx/logs/athens_error.log"
)

// shPickDir assigns the first existing directory of current, legacy to $name.
func shPickDir(name, current, legacy string) string {
	return name + "=" + current + `; [ -d "$` + name + `" ] || ` + name + "=" + legacy + "; "
}

// shPickFile assigns the first existing file of current, legacy to $name.
func shPickFile(name, current, legacy string) string {
	return name + "=" + current + `; [ -f "$` + name + `" ] || ` + name + "=" + legacy + "; "
}

// EdgeLogRoots reports the L4/L7 log directories the listed files came from.
func EdgeLogRoots(files []EdgeHourlyLogFile) map[string]string {
	roots := map[string]string{"l4": spartaHourlyLogDir, "l7": athensAccessLogDir}
	for _, f := range files {
		switch {
		case strings.HasPrefix(f.Path, spartaHourlyLogDirLegacy+"/"):
			roots["l4"] = spartaHourlyLogDirLegacy
		case strings.HasPrefix(f.Path, athensAccessLogDirLegacy+"/"):
			roots["l7"] = athensAccessLogDirLegacy
		}
	}
	return roots
}
