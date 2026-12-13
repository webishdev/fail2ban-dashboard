package server

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/webishdev/fail2ban-dashboard/internal/config"
	"github.com/webishdev/fail2ban-dashboard/internal/models"
	"github.com/webishdev/fail2ban-dashboard/internal/store"
	"github.com/webishdev/fail2ban-dashboard/internal/track"
)

func TestBuildChart_WithoutTracker(t *testing.T) {
	if chart := buildChart(nil, ""); chart != nil {
		t.Errorf("expected no chart without tracker, got %+v", chart)
	}
}

func TestBuildChartRange_Geometry(t *testing.T) {
	buckets := []track.Bucket{
		{Label: "a", Count: 0},
		{Label: "b", Count: 2},
		{Label: "c", Count: 4},
	}

	result := buildChartRange(buckets)

	if result.Total != 6 || result.Max != 4 {
		t.Errorf("expected total 6 and max 4, got %d and %d", result.Total, result.Max)
	}
	if len(result.Bars) != 3 {
		t.Fatalf("expected 3 bars, got %d", len(result.Bars))
	}
	if result.Bars[0].H != 0 || result.Bars[0].Y != chartHeight {
		t.Errorf("expected empty bar at baseline, got %+v", result.Bars[0])
	}
	if result.Bars[1].H != chartHeight/2 {
		t.Errorf("expected half height bar, got %+v", result.Bars[1])
	}
	if result.Bars[2].H != chartHeight || result.Bars[2].Y != 0 {
		t.Errorf("expected full height bar, got %+v", result.Bars[2])
	}
	for _, bar := range result.Bars {
		if !bar.ShowLabel {
			t.Errorf("expected all labels for few bars, missing %s", bar.Label)
		}
		if bar.X < 0 || bar.X+bar.W > chartWidth {
			t.Errorf("bar %s outside of chart: %+v", bar.Label, bar)
		}
	}
}

func TestBuildChartRange_LabelStep(t *testing.T) {
	result := buildChartRange(make([]track.Bucket, 30))

	shown := 0
	for _, bar := range result.Bars {
		if bar.ShowLabel {
			shown++
		}
	}
	if shown != 6 {
		t.Errorf("expected 6 labels for 30 bars, got %d", shown)
	}
	if !result.Bars[29].ShowLabel {
		t.Error("expected label for newest bar")
	}
}

func TestBuildChartRange_Empty(t *testing.T) {
	result := buildChartRange(make([]track.Bucket, 7))
	for _, bar := range result.Bars {
		if bar.H != 0 {
			t.Errorf("expected empty bars, got %+v", bar)
		}
	}
}

func createTrackTestApp(t *testing.T, tracker *track.Tracker) *fiber.App {
	t.Helper()
	dataStore := store.NewDataStore(&mockClient{jailNames: []string{"sshd"}}, 600)
	if err := dataStore.Refresh(); err != nil {
		t.Fatalf("Failed to refresh data store: %v", err)
	}
	app := fiber.New()
	if err := RegisterDashboardEndpoints(app, dataStore, nil, &config.Configuration{BasePath: "/"}, tracker); err != nil {
		t.Fatalf("Failed to register endpoints: %v", err)
	}
	return app
}

func TestChartRendering(t *testing.T) {
	tracker, err := track.Open(filepath.Join(t.TempDir(), "track.db"))
	if err != nil {
		t.Fatalf("Failed to open tracker: %v", err)
	}
	defer func() {
		_ = tracker.Close()
	}()
	jails := []models.Jail{{Name: "sshd", BannedEntries: []models.BanEntry{{Address: "192.0.2.1", BannedAt: time.Now()}}}}
	if err := tracker.Record(jails); err != nil {
		t.Fatalf("Failed to record bans: %v", err)
	}

	tests := []struct {
		name      string
		tracker   *track.Tracker
		target    string
		withChart bool
	}{
		{"overview with tracking", tracker, "/", true},
		{"detail with tracking", tracker, "/jail/sshd", true},
		{"overview without tracking", nil, "/", false},
		{"detail without tracking", nil, "/jail/sshd", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, _ := getPage(t, createTrackTestApp(t, tt.tracker), tt.target)
			hasChart := strings.Contains(body, `class="chart`)
			if hasChart != tt.withChart {
				t.Fatalf("expected chart %v, got %v", tt.withChart, hasChart)
			}
			if !tt.withChart {
				return
			}
			if !strings.Contains(body, `<details id="bans-chart"`) || !strings.Contains(body, "<summary") {
				t.Error("expected collapsible chart")
			}
			for _, r := range track.Ranges {
				if !strings.Contains(body, `data-range="`+string(r)+`"`) {
					t.Errorf("expected range %s in chart", r)
				}
			}
			if !strings.Contains(body, ": 1</title>") {
				t.Error("expected a bar with one ban")
			}
			if !strings.Contains(body, `vertical-rl]">1</span>`) {
				t.Error("expected a bar value of one")
			}
			if !strings.Contains(body, `stroke-dasharray`) {
				t.Error("expected gridlines in chart")
			}
		})
	}
}

func TestNiceScale(t *testing.T) {
	tests := []struct {
		maximum  int
		scaleMax int
		step     int
	}{
		{0, 1, 1},
		{1, 1, 1},
		{3, 3, 1},
		{4, 4, 1},
		{5, 6, 2},
		{7, 8, 2},
		{9, 10, 5},
		{17, 20, 5},
		{21, 30, 10},
		{137, 150, 50},
		{1234, 1500, 500},
	}
	for _, tt := range tests {
		scaleMax, step := niceScale(tt.maximum)
		if scaleMax != tt.scaleMax || step != tt.step {
			t.Errorf("niceScale(%d) = %d, %d, expected %d, %d", tt.maximum, scaleMax, step, tt.scaleMax, tt.step)
		}
	}
}

func TestBuildChartRange_Ticks(t *testing.T) {
	result := buildChartRange([]track.Bucket{{Label: "a", Count: 3}, {Label: "b", Count: 7}})

	if result.ScaleMax != 8 {
		t.Fatalf("expected scale up to 8, got %d", result.ScaleMax)
	}
	expected := []int{0, 2, 4, 6, 8}
	if len(result.Ticks) != len(expected) {
		t.Fatalf("expected ticks %v, got %+v", expected, result.Ticks)
	}
	for index, tick := range result.Ticks {
		if tick.Value != expected[index] {
			t.Errorf("expected tick %d, got %d", expected[index], tick.Value)
		}
	}
	if result.Ticks[0].Y != chartHeight || result.Ticks[0].Percent != 0 {
		t.Errorf("expected zero tick at baseline, got %+v", result.Ticks[0])
	}
	if top := result.Ticks[len(result.Ticks)-1]; top.Y != 0 || top.Percent != 100 {
		t.Errorf("expected top tick at the top, got %+v", top)
	}
	if bar := result.Bars[1]; bar.H != chartHeight*7/8 {
		t.Errorf("expected bar scaled to the top tick, got %+v", bar)
	}
}

func TestBuildChartRange_Values(t *testing.T) {
	result := buildChartRange([]track.Bucket{{Label: "a", Count: 0}, {Label: "b", Count: 100}, {Label: "c", Count: 4000}})

	if result.ScaleLabel != "4k" {
		t.Errorf("expected scale label 4k, got %s", result.ScaleLabel)
	}
	if result.Ticks[1].Label != "1k" {
		t.Errorf("expected tick label 1k, got %s", result.Ticks[1].Label)
	}
	if empty := result.Bars[0]; empty.Value != "" || empty.Percent != 0 {
		t.Errorf("expected no value for empty bar, got %+v", empty)
	}
	if short := result.Bars[1]; short.Value != "100" || short.Percent != 2.5 || short.ValueInside {
		t.Errorf("expected value above short bar, got %+v", short)
	}
	if tall := result.Bars[2]; tall.Value != "4k" || tall.Percent != 100 || !tall.ValueInside {
		t.Errorf("expected value inside tall bar, got %+v", tall)
	}
}

func TestValueFits(t *testing.T) {
	tests := []struct {
		value    string
		percent  float64
		expected bool
	}{
		{"1", 10, true},
		{"1", 5, false},
		{"4.2k", 25, true},
		{"4.2k", 20, false},
	}
	for _, tt := range tests {
		if actual := valueFits(tt.value, tt.percent); actual != tt.expected {
			t.Errorf("valueFits(%s, %v) = %v, expected %v", tt.value, tt.percent, actual, tt.expected)
		}
	}
}

func TestFormatCount(t *testing.T) {
	tests := []struct {
		count    int
		expected string
	}{
		{0, "0"},
		{950, "950"},
		{999, "999"},
		{1000, "1k"},
		{1050, "1.1k"},
		{4200, "4.2k"},
		{9949, "9.9k"},
		{9999, "10k"},
		{12345, "12k"},
		{150000, "150k"},
		{999999, "1M"},
		{1500000, "1.5M"},
		{25000000, "25M"},
	}
	for _, tt := range tests {
		if actual := formatCount(tt.count); actual != tt.expected {
			t.Errorf("formatCount(%d) = %s, expected %s", tt.count, actual, tt.expected)
		}
	}
}
