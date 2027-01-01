package pow

import (
	"math"
	"math/big"
)

const (
	// MinShareWork is the absolute lower bound on PoW difficulty work.
	MinShareWork uint64 = 2
	// RampFlatShares is the number of initial shares (1..16) with a 1.0x ramp.
	RampFlatShares int64 = 16
	// MaxRampFactor is the maximum difficulty multiplier at maxShares.
	MaxRampFactor = 5.6
	// MaxCapScaleFactor is the maximum dynamic daily-cap scale multiplier.
	MaxCapScaleFactor = 4.0
)

// MaxShares returns the maximum number of shares required to reach maxClaimZat
// at shareRewardZat per share.
func MaxShares(maxClaimZat, shareRewardZat int64) int64 {
	if maxClaimZat <= 0 || shareRewardZat <= 0 {
		return 0
	}
	return maxClaimZat / shareRewardZat
}

// DynamicCapScale returns 1.0 for <= 50% daily cap utilization and ramps linearly
// from 1.0 to 4.0 as utilization moves from 50% to 100%.
func DynamicCapScale(used24hZat, dailyCapZat int64) float64 {
	if dailyCapZat <= 0 {
		return MaxCapScaleFactor
	}
	if used24hZat <= 0 {
		return 1.0
	}
	util := float64(used24hZat) / float64(dailyCapZat)
	if util <= 0.5 {
		return 1.0
	}
	if util >= 1.0 {
		return MaxCapScaleFactor
	}
	return 1.0 + (MaxCapScaleFactor-1.0)*(util-0.5)/0.5
}

// ComputeShareWork computes the required PoW work for zero-based shareIndex:
//   - shareNum = shareIndex + 1
//   - shareNum <= 16: ramp = 1.0
//   - shareNum > 16: linear ramp from 1.0 at shareNum=17 to 5.6 at shareNum=maxShares
//     (clamped to [1.0, 5.6])
//   - multiplies baseWork * ramp * DynamicCapScale(used24hZat, dailyCapZat), rounds,
//     and clamps to >= 2.
func ComputeShareWork(baseWork uint64, shareIndex int64, maxShares int64, used24hZat, dailyCapZat int64) uint64 {
	if baseWork < MinShareWork {
		baseWork = MinShareWork
	}
	shareNum := shareIndex + 1
	ramp := 1.0
	if shareNum > RampFlatShares+1 {
		denom := maxShares - (RampFlatShares + 1)
		if denom < 1 {
			denom = 1
		}
		ramp = 1.0 + (MaxRampFactor-1.0)*float64(shareNum-(RampFlatShares+1))/float64(denom)
		if ramp < 1.0 {
			ramp = 1.0
		} else if ramp > MaxRampFactor {
			ramp = MaxRampFactor
		}
	}

	scale := DynamicCapScale(used24hZat, dailyCapZat)
	raw := math.Round(float64(baseWork) * ramp * scale)
	if math.IsNaN(raw) || raw < float64(MinShareWork) {
		return MinShareWork
	}
	if raw >= float64(math.MaxUint64) {
		return math.MaxUint64
	}
	return uint64(raw)
}

// ClampPayoutByTimeFloor enforces the server-side time floor using pure integer
// arithmetic:
//   - timeAllowedZat = (maxClaimZat * elapsedSec) / minMaxClaimSec when minMaxClaimSec > 0 && elapsedSec < minMaxClaimSec, else maxClaimZat
//   - payoutZat = min(accumulatedZat, timeAllowedZat, remainingCapZat)
//   - retryAfterSec is the remaining seconds until timeAllowedZat reaches min(accumulatedZat, remainingCapZat, maxClaimZat), or 0 when not clamped by the time floor.
func ClampPayoutByTimeFloor(accumulatedZat, maxClaimZat, remainingCapZat, elapsedSec, minMaxClaimSec int64) (payoutZat, timeAllowedZat, retryAfterSec int64) {
	if accumulatedZat < 0 {
		accumulatedZat = 0
	}
	if maxClaimZat < 0 {
		maxClaimZat = 0
	}
	if remainingCapZat < 0 {
		remainingCapZat = 0
	}
	if elapsedSec < 0 {
		elapsedSec = 0
	}

	if minMaxClaimSec > 0 && elapsedSec < minMaxClaimSec {
		timeAllowedZat = mulDivFloorInt64(maxClaimZat, elapsedSec, minMaxClaimSec)
	} else {
		timeAllowedZat = maxClaimZat
	}

	payoutZat = accumulatedZat
	if timeAllowedZat < payoutZat {
		payoutZat = timeAllowedZat
	}
	if remainingCapZat < payoutZat {
		payoutZat = remainingCapZat
	}

	if minMaxClaimSec > 0 && elapsedSec < minMaxClaimSec && maxClaimZat > 0 {
		desired := accumulatedZat
		if remainingCapZat < desired {
			desired = remainingCapZat
		}
		if maxClaimZat < desired {
			desired = maxClaimZat
		}
		if payoutZat < desired {
			retryAfterSec = TimeFloorRetryAfterSec(desired, maxClaimZat, elapsedSec, minMaxClaimSec)
		}
	}

	return payoutZat, timeAllowedZat, retryAfterSec
}

// TimeFloorRetryAfterSec returns the number of seconds the client must wait from
// elapsedSec until the time floor allows at least targetZat (typically minPayoutZat).
// Returns 0 if targetZat is already allowed, minMaxClaimSec <= 0, or targetZat > maxClaimZat.
func TimeFloorRetryAfterSec(targetZat, maxClaimZat, elapsedSec, minMaxClaimSec int64) int64 {
	if targetZat <= 0 || maxClaimZat <= 0 || minMaxClaimSec <= 0 || targetZat > maxClaimZat {
		return 0
	}
	if elapsedSec < 0 {
		elapsedSec = 0
	}
	if elapsedSec >= minMaxClaimSec {
		return 0
	}
	allowedNow := mulDivFloorInt64(maxClaimZat, elapsedSec, minMaxClaimSec)
	if allowedNow >= targetZat {
		return 0
	}
	neededSec := mulDivCeilInt64(targetZat, minMaxClaimSec, maxClaimZat)
	if neededSec <= elapsedSec {
		return 1
	}
	return neededSec - elapsedSec
}

func mulDivFloorInt64(a, b, d int64) int64 {
	if a <= 0 || b <= 0 || d <= 0 {
		return 0
	}
	if a <= math.MaxInt64/b {
		return (a * b) / d
	}
	prod := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
	q := new(big.Int).Div(prod, big.NewInt(d))
	return q.Int64()
}

func mulDivCeilInt64(a, b, d int64) int64 {
	if a <= 0 || b <= 0 || d <= 0 {
		return 0
	}
	if a <= math.MaxInt64/b {
		prod := a * b
		if prod <= math.MaxInt64-(d-1) {
			return (prod + d - 1) / d
		}
	}
	prod := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
	prod.Add(prod, big.NewInt(d-1))
	q := new(big.Int).Div(prod, big.NewInt(d))
	return q.Int64()
}
