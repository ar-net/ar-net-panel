package productivity

import (
	"path/filepath"
	"strings"
)

// Functional app groups (Axence-style summary labels).
const (
	GroupDocumentEditing  = "Document editing"
	GroupWebBrowsing      = "Web Browsing"
	GroupEmail            = "E-mail"
	GroupInstantMessenger = "Instant Messengers"
	GroupOffice           = "Office / productivity"
	GroupDevelopment      = "Development"
	GroupRemoteAccess     = "Remote access"
	GroupSystem           = "System"
	GroupUnassigned       = "- Nieprzypisane -"
)

type appGroupRule struct {
	group    string
	patterns []string
}

// IsSystemNoise reports Windows / shell / agent helper processes that should not
// dominate user-facing application usage summaries.
func IsSystemNoise(exeOrDisplay string) bool {
	n := normalizeExe(exeOrDisplay)
	if n == "" {
		return true
	}
	if systemNoiseSet[n] {
		return true
	}
	for _, p := range systemNoisePrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// AppGroup maps an executable / display name to a functional group.
func AppGroup(exeOrDisplay string) string {
	n := normalizeExe(exeOrDisplay)
	if n == "" {
		return GroupUnassigned
	}
	if IsSystemNoise(n) {
		return GroupSystem
	}
	for _, rule := range appGroupRules {
		for _, p := range rule.patterns {
			if n == p || strings.HasPrefix(n, p) || strings.Contains(n, p) {
				return rule.group
			}
		}
	}
	return GroupUnassigned
}

func normalizeExe(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, `/`)
	s = filepath.Base(s)
	return s
}

var systemNoiseSet = map[string]bool{
	"idle": true, "system": true, "registry": true, "smss.exe": true,
	"csrss.exe": true, "wininit.exe": true, "services.exe": true, "lsass.exe": true,
	"svchost.exe": true, "fontdrvhost.exe": true, "dwm.exe": true, "winlogon.exe": true,
	"logonui.exe": true, "userinit.exe": true, "sihost.exe": true, "taskhostw.exe": true,
	"taskhost.exe": true, "runtimebroker.exe": true, "applicationframehost.exe": true,
	"shellexperiencehost.exe": true, "startmenuexperiencehost": true,
	"startmenuexperiencehost.exe": true, "searchapp.exe": true, "searchhost.exe": true,
	"searchui.exe": true, "shellhost.exe": true, "textinputhost.exe": true,
	"ctfmon.exe": true, "conhost.exe": true, "dllhost.exe": true, "rundll32.exe": true,
	"backgroundtaskhost.exe": true, "smartscreen.exe": true, "chxsmartscreen.exe": true,
	"securityhealthservice.exe": true, "securityhealthsystray.exe": true,
	"securityhealthhost.exe": true, "msmpeng.exe": true, "nissrv.exe": true,
	"widgets.exe": true, "widgetservice.exe": true, "lockapp.exe": true,
	"systemsettings.exe": true, "systemsettingsbroker.exe": true,
	"useroobebroker.exe": true, "comppkgsrv.exe": true, "crossdeviceservice.exe": true,
	"crossdeviceresume.exe": true, "phoneexperiencehost.exe": true,
	"video.ui.exe": true, "gamebar.exe": true, "gamebarftserver.exe": true,
	"nvdisplay.container.exe": true, "nvcontainer.exe": true,
	"rtkauduservice64.exe": true, "audiodg.exe": true, "spoolsv.exe": true,
	"splwow64.exe": true, "wudfhost.exe": true, "dashost.exe": true,
	"vmtoolsd.exe": true, "vmware-tray.exe": true, "vgauth.exe": true,
	"arnetagent.exe": true, "arnetagenttray.exe": true, "arnetremotehelper.exe": true,
	"nvisiona_session.exe": true, "nvision.exe": true, "tvnserver.exe": true,
	"identity_helper.exe": true, "crashhelper.exe": true, "mscopilot_proxy.exe": true,
	"storedesktopextension.exe": true, "deskupdatenotifier.exe": true,
	"mmc.exe": true, "werfault.exe": true, "wermgr.exe": true,
	"memory compression": true, "secure system": true,
}

var systemNoisePrefixes = []string{
	"windows.", "microsoft.windows.", "shellapp.", "systemsettings",
}

// Ordered: more specific groups first.
var appGroupRules = []appGroupRule{
	{GroupEmail, []string{
		"outlook.exe", "outlook for windows.exe", "hxoutlook.exe", "olk.exe",
		"thunderbird.exe", "mailbird.exe", "emclient.exe",
	}},
	{GroupDocumentEditing, []string{
		"winword.exe", "excel.exe", "powerpnt.exe", "mspub.exe", "msaccess.exe",
		"onenote.exe", "onenoteim.exe", "acrobat.exe", "acrord32.exe",
		"foxitreader.exe", "foxitpdfreader.exe", "notepad.exe", "notepad++.exe",
		"wordpad.exe", "write.exe", "soffice.bin", "soffice.exe", "libreoffice",
		"wps.exe", "et.exe", "wpp.exe",
	}},
	{GroupWebBrowsing, []string{
		"msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "opera.exe",
		"vivaldi.exe", "iexplore.exe", "waterfox.exe", "librewolf.exe",
		"msedgewebview2.exe",
	}},
	{GroupInstantMessenger, []string{
		"ms-teams.exe", "teams.exe", "slack.exe", "discord.exe",
		"zoom.exe", "skype.exe", "skypeapp.exe", "telegram.exe", "whatsapp.exe",
		"signal.exe", "element.exe", "webex.exe",
	}},
	{GroupOffice, []string{
		"planner.exe", "to-do.exe", "notion.exe", "evernote.exe", "obsidian.exe",
		"figma.exe", "canva.exe", "miro.exe", "dropbox.exe", "onedrive.exe",
	}},
	{GroupDevelopment, []string{
		"code.exe", "devenv.exe", "idea64.exe", "pycharm64.exe",
		"webstorm64.exe", "rider64.exe", "goland64.exe", "clion64.exe",
		"sublime_text.exe", "atom.exe", "windowsterminal.exe",
		"wt.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "git.exe", "git-bash.exe",
	}},
	{GroupRemoteAccess, []string{
		"mstsc.exe", "msrdc.exe", "anydesk.exe", "teamviewer.exe", "rustdesk.exe",
		"vncviewer.exe", "tvnviewer.exe",
	}},
}
