package engine_test

import "github.com/ErenYeager1836/provenstrike/internal/plan"

type paction = plan.Action

const (
	engineActTool   = plan.ActTool
	engineActDetect = plan.ActDetect
)

func pa(k plan.ActionKind, ref, target string) plan.Action {
	return plan.Action{Kind: k, Ref: ref, Target: target}
}
