package pow

import (
	"math"
	"testing"
)

func TestMaxShares(t *testing.T) {
	if got := MaxShares(20_000_000, 125_000); got != 160 {
		t.Fatalf("MaxShares(20M, 125k) = %d, want 160", got)
	}
	if got := MaxShares(0, 125_000); got != 0 {
		t.Fatalf("MaxShares(0, 125k) = %d, want 0", got)
	}
	if got := MaxShares(20_000_000, 0); got != 0 {
		t.Fatalf("MaxShares(20M, 0) = %d, want 0", got)
	}
	if got := MaxShares(20_000_000, -1); got != 0 {
		t.Fatalf("MaxShares(20M, -1) = %d, want 0", got)
	}
}

func TestDynamicCapScale(t *testing.T) {
	const capZat int64 = 1_000_000_000 // 10 TAZ
	cases := []struct {
		name string
		used int64
		cap  int64
		want float64
	}{
		{"negative_used", -100, capZat, 1.0},
		{"zero_used", 0, capZat, 1.0},
		{"quarter_used", 250_000_000, capZat, 1.0},
		{"half_used", 500_000_000, capZat, 1.0},
		{"three_quarters_used", 750_000_000, capZat, 2.5},
		{"ninety_percent_used", 900_000_000, capZat, 3.4},
		{"full_used", 1_000_000_000, capZat, 4.0},
		{"over_cap", 1_500_000_000, capZat, 4.0},
		{"zero_cap", 0, 0, 4.0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DynamicCapScale(tc.used, tc.cap)
			if math.Abs(got-tc.want) > 1e-9 {
				t.Fatalf("DynamicCapScale(%d, %d) = %.12f, want %.12f", tc.used, tc.cap, got, tc.want)
			}
		})
	}
}

func TestComputeShareWorkRampAndCapScale(t *testing.T) {
	const baseWork uint64 = 8_000_000
	const maxShares int64 = 160
	const dailyCap int64 = 1_000_000_000

	// shareNum 1..16 (shareIndex 0..15) => 1.0x
	for idx := int64(0); idx < 16; idx++ {
		if got := ComputeShareWork(baseWork, idx, maxShares, 0, dailyCap); got != baseWork {
			t.Fatalf("shareIndex=%d (shareNum=%d): got %d, want %d", idx, idx+1, got, baseWork)
		}
	}

	// shareNum 17 (shareIndex 16) => 1.0x
	if got := ComputeShareWork(baseWork, 16, maxShares, 0, dailyCap); got != baseWork {
		t.Fatalf("shareIndex=16 (shareNum=17): got %d, want %d", got, baseWork)
	}

	// shareNum 18..160 must increase monotonically to 5.6x at shareNum 160.
	prev := baseWork
	for idx := int64(17); idx < maxShares; idx++ {
		got := ComputeShareWork(baseWork, idx, maxShares, 0, dailyCap)
		if got <= prev {
			t.Fatalf("shareIndex=%d: expected strictly increasing work > %d, got %d", idx, prev, got)
		}
		prev = got
	}

	want160 := uint64(math.Round(float64(baseWork) * 5.6))
	if got160 := ComputeShareWork(baseWork, 159, maxShares, 0, dailyCap); got160 != want160 {
		t.Fatalf("shareIndex=159 (shareNum=160): got %d, want %d", got160, want160)
	}

	// Past maxShares clamps at 5.6x.
	if gotOver := ComputeShareWork(baseWork, 200, maxShares, 0, dailyCap); gotOver != want160 {
		t.Fatalf("shareIndex=200: got %d, want %d", gotOver, want160)
	}

	// Combined 5.6x ramp and 4.0x cap scale at 100% cap utilization.
	wantFull := uint64(math.Round(float64(baseWork) * 5.6 * 4.0))
	if gotFull := ComputeShareWork(baseWork, 159, maxShares, dailyCap, dailyCap); gotFull != wantFull {
		t.Fatalf("full ramp + full cap: got %d, want %d", gotFull, wantFull)
	}

	// Minimum work clamp >= 2.
	if gotMin := ComputeShareWork(1, 0, maxShares, 0, dailyCap); gotMin != 2 {
		t.Fatalf("ComputeShareWork(1, ...): got %d, want 2", gotMin)
	}
	if gotZero := ComputeShareWork(0, 0, maxShares, 0, dailyCap); gotZero != 2 {
		t.Fatalf("ComputeShareWork(0, ...): got %d, want 2", gotZero)
	}

	// Small maxShares <= 17 must not divide by zero or NaN.
	if gotSmall := ComputeShareWork(baseWork, 17, 17, 0, dailyCap); gotSmall != want160 {
		t.Fatalf("ComputeShareWork with maxShares=17, shareIndex=17: got %d, want %d", gotSmall, want160)
	}
}

func TestClampPayoutByTimeFloor(t *testing.T) {
	const maxClaim int64 = 20_000_000 // 0.2 TAZ
	const minPayout int64 = 1_000_000 // 0.01 TAZ
	const minMaxSec int64 = 90
	const largeCap int64 = 1_000_000_000

	// Elapsed 0s => timeAllowed=0, payout=0.
	p, ta, retry := ClampPayoutByTimeFloor(5_000_000, maxClaim, largeCap, 0, minMaxSec)
	if p != 0 || ta != 0 || retry <= 0 {
		t.Fatalf("elapsed=0: got (%d, %d, %d), want payout=0, ta=0, retry>0", p, ta, retry)
	}

	// Elapsed 2s => floor(20M * 2 / 90) = 444_444 zat.
	p, ta, retry = ClampPayoutByTimeFloor(5_000_000, maxClaim, largeCap, 2, minMaxSec)
	if ta != 444_444 || p != 444_444 {
		t.Fatalf("elapsed=2: got payout=%d, ta=%d, want 444444", p, ta)
	}
	if retry <= 0 {
		t.Fatalf("elapsed=2: expected retry > 0, got %d", retry)
	}

	// Helper retryAfterSec for MIN_PAYOUT_TAZ: at t=5s, 20M*5/90 = 1_111_111 >= 1M -> retry = 5 - 2 = 3s.
	if r := TimeFloorRetryAfterSec(minPayout, maxClaim, 2, minMaxSec); r != 3 {
		t.Fatalf("TimeFloorRetryAfterSec(1M, 20M, 2, 90) = %d, want 3", r)
	}
	if r := TimeFloorRetryAfterSec(minPayout, maxClaim, 5, minMaxSec); r != 0 {
		t.Fatalf("TimeFloorRetryAfterSec(1M, 20M, 5, 90) = %d, want 0", r)
	}

	// Elapsed 2s, but accumulated (300_000) < timeAllowed (444_444) => not clamped by time floor.
	p, ta, retry = ClampPayoutByTimeFloor(300_000, maxClaim, largeCap, 2, minMaxSec)
	if p != 300_000 || ta != 444_444 || retry != 0 {
		t.Fatalf("unclamped accumulated: got (%d, %d, %d), want (300000, 444444, 0)", p, ta, retry)
	}

	// Elapsed 45s => timeAllowed = 10_000_000, remainingCap = 2_000_000 => capped by remainingCap.
	p, ta, retry = ClampPayoutByTimeFloor(15_000_000, maxClaim, 2_000_000, 45, minMaxSec)
	if p != 2_000_000 || ta != 10_000_000 || retry != 0 {
		t.Fatalf("capped by remainingCap: got (%d, %d, %d), want (2000000, 10000000, 0)", p, ta, retry)
	}

	// Elapsed >= minMaxSec => timeAllowed = maxClaim, payout = min(accumulated, maxClaim, remainingCap).
	p, ta, retry = ClampPayoutByTimeFloor(25_000_000, maxClaim, largeCap, 90, minMaxSec)
	if p != maxClaim || ta != maxClaim || retry != 0 {
		t.Fatalf("elapsed==minMaxSec: got (%d, %d, %d), want (%d, %d, 0)", p, ta, retry, maxClaim, maxClaim)
	}
	p, ta, retry = ClampPayoutByTimeFloor(12_000_000, maxClaim, largeCap, 150, minMaxSec)
	if p != 12_000_000 || ta != maxClaim || retry != 0 {
		t.Fatalf("elapsed>minMaxSec: got (%d, %d, %d), want (12000000, %d, 0)", p, ta, retry, maxClaim)
	}

	// minMaxClaimSec == 0 disables time floor.
	p, ta, retry = ClampPayoutByTimeFloor(12_000_000, maxClaim, largeCap, 0, 0)
	if p != 12_000_000 || ta != maxClaim || retry != 0 {
		t.Fatalf("minMaxSec=0: got (%d, %d, %d), want (12000000, %d, 0)", p, ta, retry, maxClaim)
	}

	// Overflow-safe integer math for huge values.
	const hugeMax int64 = 1_000_000_000_000_000 // 1e15
	p, ta, retry = ClampPayoutByTimeFloor(hugeMax, hugeMax, hugeMax, 1_000_000, 10_000_000)
	if ta != 100_000_000_000_000 || p != 100_000_000_000_000 || retry != 9_000_000 {
		t.Fatalf("huge values: got (%d, %d, %d), want (1e14, 1e14, 9e6)", p, ta, retry)
	}
}
