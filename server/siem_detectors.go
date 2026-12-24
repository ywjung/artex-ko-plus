package server

import (
	"context"
	"log"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

// siemLiveView is how long after a view's end it still counts as one up to
// now: it takes a while to be read.
const siemLiveView = 5 * time.Minute

// joinSIEMDetectors remembers the detectors the overview listed, and sets the
// ones that were removed in its range: OpenSearch itself keeps no trace of a
// deleted detector. A failure leaves them out with a warning.
func (s *Server) joinSIEMDetectors(ctx context.Context, sourceID int64, cluster string, out *securitysource.Overview) {
	pg := s.m.pg
	if pg == nil || out == nil || out.Detections == nil || out.Detections.Watch == nil || out.Detections.Watch.Listing == nil {
		return
	}
	watch := out.Detections.Watch
	l := watch.Listing
	listing := db.SIEMDetectorListing{Cluster: cluster, At: l.At, Types: l.Types, Complete: l.Complete,
		Detectors: make([]db.SIEMDetector, len(l.Detectors))}
	for i, d := range l.Detectors {
		listing.Detectors[i] = db.SIEMDetector{ID: d.ID, Name: d.Name, LogType: d.LogType, Rules: d.Rules, Enabled: d.Enabled, StoppedAt: d.StoppedAt}
	}
	end := out.End
	if l.At.Before(end.Add(siemLiveView)) && l.At.After(end) {
		end = l.At // it was listed a little after the view's end was set
	}
	err := pg.RecordSIEMDetectors(ctx, sourceID, listing)
	var gone []db.GoneSIEMDetector
	if err == nil {
		gone, err = pg.ListGoneSIEMDetectors(ctx, sourceID, l.Types, out.Start, end)
	}
	if err != nil {
		log.Printf("[siem] 연결 %d 탐지기 목록 기록 실패: %v", sourceID, err)
		out.Warnings = append(out.Warnings, "전에 있던 탐지기와 견주지 못해, 지워진 탐지기가 있는지 알 수 없습니다")
		return
	}
	for _, g := range gone {
		watch.Deleted = append(watch.Deleted, securitysource.DeletedDetector{ID: g.ID, Name: g.Name, SeenAt: g.SeenAt.UTC(), At: g.At.UTC(), Rules: g.Rules})
	}
}
