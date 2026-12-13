package server

import (
	"math"
	"strconv"
	"strings"

	"github.com/gofiber/fiber/v3/log"
	"github.com/webishdev/fail2ban-dashboard/internal/track"
)

// chart geometry in SVG viewBox units, the SVG is stretched to the available width
const (
	chartWidth  = 600.0
	chartHeight = 140.0
	chartBarGap = 0.2
	// chartMaxTicks limits the number of steps on the Y scale above zero
	chartMaxTicks = 4
	// chartManyBars is the number of bars above which labels are thinned out
	chartManyBars = 12
)

// estimated rendering size in CSS pixels to decide whether a vertical value fits inside its bar
const (
	// chartPixelHeight matches the h-40 class of the chart
	chartPixelHeight = 160.0
	// chartValueCharPixels is the length of one character of the value at text-[10px]
	chartValueCharPixels = 7.0
	// chartValuePadding is the space kept free above and below the value inside the bar
	chartValuePadding = 4.0
)

var chartTitles = map[track.Range]string{
	track.RangeWeek:  "Week",
	track.RangeMonth: "Month",
	track.RangeYear:  "Year",
}

type chartData struct {
	ID     string
	Width  float64
	Height float64
	Ranges []chartRange
}

type chartRange struct {
	Key     string
	Title   string
	Checked bool
	Total   int
	Max     int
	// ScaleMax is the value at the top of the Y scale
	ScaleMax int
	// ScaleLabel is the formatted ScaleMax
	ScaleLabel string
	Ticks      []chartTick
	Bars       []chartBar
}

// chartTick is a value on the Y scale with a gridline
type chartTick struct {
	Value int
	Label string
	// Y is the gridline position in SVG viewBox units
	Y float64
	// Percent is the label position from the bottom of the chart
	Percent float64
}

type chartBar struct {
	X     float64
	Y     float64
	W     float64
	H     float64
	Label string
	Count int
	// Value is the formatted count, empty for empty bars
	Value string
	// Percent is the bar height relative to the chart height
	Percent float64
	// ValueInside is set when the bar is high enough to write the value inside it
	ValueInside bool
	ShowLabel   bool
	// MinorLabel labels are hidden on small screens
	MinorLabel bool
}

// buildChart creates the bans chart for all jails or the given jail, nil when tracking is disabled or failed.
func buildChart(tracker *track.Tracker, jailName string) *chartData {
	if tracker == nil {
		return nil
	}

	chart := &chartData{
		ID:     "bans",
		Width:  chartWidth,
		Height: chartHeight,
		Ranges: make([]chartRange, 0, len(track.Ranges)),
	}

	for index, r := range track.Ranges {
		buckets, err := tracker.Counts(jailName, r)
		if err != nil {
			log.Errorf("Could not count bans for %s: %s", r, err)
			return nil
		}
		chartRange := buildChartRange(buckets)
		chartRange.Key = string(r)
		chartRange.Title = chartTitles[r]
		chartRange.Checked = index == 0
		chart.Ranges = append(chart.Ranges, chartRange)
	}

	return chart
}

func buildChartRange(buckets []track.Bucket) chartRange {
	result := chartRange{
		Bars: make([]chartBar, len(buckets)),
	}
	if len(buckets) == 0 {
		return result
	}

	for _, bucket := range buckets {
		result.Total += bucket.Count
		result.Max = max(result.Max, bucket.Count)
	}

	// show every label for few bars, otherwise every fifth counted from the newest
	labelStep := 1
	if len(buckets) > chartManyBars {
		labelStep = 5
	}
	// more than a week of labels does not fit on small screens, every second one is hidden there
	minorLabels := labelStep == 1 && len(buckets) > 7

	scaleMax, step := niceScale(result.Max)
	result.ScaleMax = scaleMax
	result.ScaleLabel = formatCount(scaleMax)
	for value := 0; value <= scaleMax; value += step {
		ratio := float64(value) / float64(scaleMax)
		result.Ticks = append(result.Ticks, chartTick{
			Value:   value,
			Label:   formatCount(value),
			Y:       chartHeight * (1 - ratio),
			Percent: 100 * ratio,
		})
	}

	slot := chartWidth / float64(len(buckets))
	width := slot * (1 - chartBarGap)
	for index, bucket := range buckets {
		height := chartHeight * float64(bucket.Count) / float64(scaleMax)
		percent := 100 * float64(bucket.Count) / float64(scaleMax)
		value := ""
		if bucket.Count > 0 {
			value = formatCount(bucket.Count)
		}
		fromNewest := len(buckets) - 1 - index
		result.Bars[index] = chartBar{
			X:           slot*float64(index) + (slot-width)/2,
			Y:           chartHeight - height,
			W:           width,
			H:           height,
			Label:       bucket.Label,
			Count:       bucket.Count,
			Value:       value,
			Percent:     percent,
			ValueInside: valueFits(value, percent),
			ShowLabel:   fromNewest%labelStep == 0,
			MinorLabel:  minorLabels && fromNewest%2 == 1,
		}
	}

	return result
}

// valueFits reports whether the vertically written value fits inside a bar of the given height in percent.
func valueFits(value string, percent float64) bool {
	needed := float64(len(value))*chartValueCharPixels + 2*chartValuePadding
	return chartPixelHeight*percent/100 >= needed
}

// niceScale returns the top of the Y scale and the step between ticks for the given maximum,
// steps are 1, 2 or 5 times a power of ten and the scale has at most chartMaxTicks steps.
func niceScale(maximum int) (scaleMax int, step int) {
	maximum = max(maximum, 1)
	for magnitude := 1; ; magnitude *= 10 {
		for _, factor := range []int{1, 2, 5} {
			step = factor * magnitude
			steps := (maximum + step - 1) / step
			if steps <= chartMaxTicks {
				return steps * step, step
			}
		}
	}
}

// formatCount shortens large counts with a suffix, one decimal is kept below ten, e.g. 4200 becomes 4.2k and 12345 becomes 12k.
func formatCount(count int) string {
	if count < 1000 {
		return strconv.Itoa(count)
	}
	suffixes := []string{"k", "M", "G"}
	value := float64(count)
	for index, suffix := range suffixes {
		value /= 1000
		if math.Round(value*10) < 100 {
			text := strconv.FormatFloat(math.Round(value*10)/10, 'f', 1, 64)
			return strings.TrimSuffix(text, ".0") + suffix
		}
		if rounded := math.Round(value); rounded < 1000 || index == len(suffixes)-1 {
			return strconv.Itoa(int(rounded)) + suffix
		}
	}
	return strconv.Itoa(count)
}
