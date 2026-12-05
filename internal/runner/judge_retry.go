package runner

import (
	"context"
	"errors"
	"time"
)

type JudgeAttempt struct {
	CommandStarted *bool       `json:"commandStarted,omitempty"`
	Status         string      `json:"status"`
	Error          string      `json:"error"`
	Result         interface{} `json:"result"`
	DurationMs     int64       `json:"durationMs"`
}

// maxJudgeAttempts bounds judge invocations per run. Only a judge command that
// exits successfully without a JSON object is retried; a failed judge command
// keeps its own error and is never retried.
const maxJudgeAttempts = 2

type judgeAttemptOutcome struct {
	result    *JudgeResult
	retryable bool
}

func RunJudge(opts JudgeOptions, artifact Artifact, commandRunner CommandRunner, timeout time.Duration, env map[string]string, sandboxMode string) (*JudgeResult, error) {
	return RunJudgeContext(context.Background(), opts, artifact, commandRunner, timeout, env, sandboxMode)
}

func RunJudgeContext(ctx context.Context, opts JudgeOptions, artifact Artifact, commandRunner CommandRunner, timeout time.Duration, env map[string]string, sandboxMode string) (*JudgeResult, error) {
	ctx = workContext(ctx)
	if timeout == 0 {
		timeout = 20 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	if callerDeadline, ok := ctx.Deadline(); ok && callerDeadline.Before(deadline) {
		deadline = callerDeadline
	}
	commands := &boundCommandRunner{ctx: ctx, runner: commandRunner}
	result, err := runJudgeAttempts(ctx, opts, artifact, commands, deadline, env, sandboxMode, harnessInputs{inputLimit: opts.InputLimit})
	var tooLarge *judgeInputTooLargeError
	if !errors.As(err, &tooLarge) {
		return result, err
	}
	// The single prompt was never sent: it exceeds the judge's declared
	// input limit. Deliver the evidence in stages when configured, otherwise
	// fail closed with a typed error instead of a truncated or refused prompt.
	if opts.StagedReview != nil && opts.EvidenceOnly {
		return runStagedJudge(ctx, opts, artifact, commands, deadline, env, sandboxMode, tooLarge)
	}
	return &JudgeResult{
		Status:         "failed",
		CommandStarted: boolPointer(false),
		Error:          redactEnvValues(tooLarge.Error(), env),
		ErrorCode:      JudgeErrorInputTooLarge,
		Input: &JudgeInputRecord{
			Delivery:              judgeDeliverySingle,
			MaxChars:              tooLarge.limit.MaxChars,
			MaxEstimatedTokens:    tooLarge.limit.MaxEstimatedTokens,
			SingleChars:           tooLarge.chars,
			SingleEstimatedTokens: tooLarge.tokens,
		},
	}, nil
}

// runJudgeAttempts runs the verdict command, retrying once when it exits
// successfully without a JSON object. A prompt over the declared input limit
// is returned as *judgeInputTooLargeError before any command starts.
func runJudgeAttempts(ctx context.Context, opts JudgeOptions, artifact Artifact, commands *boundCommandRunner, deadline time.Time, env map[string]string, sandboxMode string, inputs harnessInputs) (*JudgeResult, error) {
	attempts := []JudgeAttempt{}
	var lastResult *JudgeResult
	for {
		startedAt := time.Now()
		outcome, err := runHarnessAttemptInputs(ctx, judgeHarness, opts.Command, opts.Files, opts.EvidenceOnly, artifact, commands, deadline, env, sandboxMode, inputs)
		if err != nil {
			failed := &JudgeResult{Status: "failed", CommandStarted: boolPointer(false), Error: redactEnvValues(err.Error(), env)}
			if lastResult != nil {
				retryError := "Judge retry could not start: " + redactEnvValues(err.Error(), env)
				lastResult.Error = retryError
				lastResult.Attempts = append(attempts, JudgeAttempt{
					Status: "failed", Error: retryError, DurationMs: time.Since(startedAt).Milliseconds(), CommandStarted: boolPointer(false),
				})
				return lastResult, ctx.Err()
			}
			return failed, err
		}
		attempt := JudgeAttempt{
			CommandStarted: outcome.result.CommandStarted,
			Status:         outcome.result.Status, Error: outcome.result.Error, Result: outcome.result.Result,
			DurationMs: time.Since(startedAt).Milliseconds(),
		}
		attempts = append(attempts, attempt)
		outcome.result.Attempts = attempts
		lastResult = outcome.result
		if err := errors.Join(commands.failure, ctx.Err()); err != nil {
			lastResult.Status = "failed"
			lastResult.Error = commandError(err, lastResult.Error, env)
			return lastResult, err
		}
		if !outcome.retryable || len(attempts) >= maxJudgeAttempts || time.Until(deadline) <= 0 {
			return outcome.result, nil
		}
	}
}
