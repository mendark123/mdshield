package engine

import (
	"github.com/mendark123/mdshield/internal/panel"
	"github.com/mendark123/mdshield/internal/weblogs"
)

// WebLogs returns the websites' access logs read by the web rules: chosen
// for the detected panel, or weblogs.files of the configuration.
func (e *Engine) WebLogs() weblogs.Choice {
	return weblogs.Find(panel.Detect(e.Cfg.General.Panel), e.Cfg.WebLogs.Files)
}
