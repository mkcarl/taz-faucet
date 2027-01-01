package zcash

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

// Official F4Jumble test vectors from:
// https://github.com/zcash/zcash-test-vectors/blob/master/test-vectors/json/f4jumble.json
var officialF4JumbleVectors = []struct {
	name       string
	normalHex  string
	jumbledHex string
}{
	{
		name:       "len_48",
		normalHex:  "5d7a8f739a2d9e945b0ce152a8049e294c4d6e66b164939daffa2ef6ee6921481cdd86b3cc4318d9614fc820905d042b",
		jumbledHex: "0304d029141b995da5387c125970673504d6c764d91ea6c082123770c7139ccd88ee27368cd0c0921a0444c8e5858d22",
	},
	{
		name:       "len_64",
		normalHex:  "b1ef9ca3f24988c7b3534201cfb1cd8dbf69b8250c18ef41294ca97993db546c1fe01f7e9c8e36d6a5e29d4e30a73594bf5098421c69378af1e40f64e125946f",
		jumbledHex: "5271fa3321f3adbcfb075196883d542b438ec6339176537daf859841fe6a56222bff76d1662b5509a9e1079e446eeedd2e683c31aae3ee1851d7954328526be1",
	},
	{
		name:       "len_128",
		normalHex:  "62c2fa7b2fecbcb64b6968912a6381ce3dc166d56a1d62f5a8d7551db5fd9313e8c7203d996af7d477083756d59af80d06a745f44ab023752cb5b406ed8985e18130ab33362697b0e4e4c763ccb8f676495c222f7fba1e31defa3d5a57efc2e1e9b01a035587d5fb1a38e01d94903d3c3e0ad3360c1d3710acd20b183e31d49f",
		jumbledHex: "498cf1b1ba6f4577effe64151d67469adc30acc325e326207e7d78487085b4162669f82f02f9774c0cc26ae6e1a76f1e266c6a9a8a2f4ffe8d2d676b1ed71cc47195a3f19208998f7d8cdfc0b74d2a96364d733a62b4273c77d9828aa1fa061588a7c4c88dd3d3dde02239557acfaad35c55854f4541e1a1b3bc8c17076e7316",
	},
	{
		name:       "len_129",
		normalHex:  "25c9a138f49b1a537edcf04be34a9851a7af9db6990ed83dd64af3597c04323ea51b0052ad8084a8b9da948d320dadd64f5431e61ddf658d24ae67c22c8d1309131fc00fe7f235734276d38d47f1e191e00c7a1d48af046827591e9733a97fa6b679f3dc601d008285edcbdae69ce8fc1be4aac00ff2711ebd931de518856878f7",
		jumbledHex: "7508a3a146714f229db91b543e240633ed57853f6451c9db6d64c6e86af1b88b28704f608582c53c51ce7d5b8548827a971d2b98d41b7f6258655902440cd66ee11e84dbfac7d2a43696fd0468810a3d9637c3fa58e7d2d341ef250fa09b9fb71a78a41d389370138a55ea58fcde779d714a04e0d30e61dc2d8be0da61cd684509",
	},
	{
		name:       "len_192",
		normalHex:  "3476f21a482ec9378365c8f7393c94e2885315eb4671098b79535e790fe53e29fef2b3766697ac32b4f473f468a008e72389fc03880d780cb07fcfaabe3f1a84b27db59a4a153d882d2b2103596555ed9494c6ac893c49723833ec8926c1039586a7afcf4a0d9c731e985d99589c8bb838e8aaf745533ed9e8ae3a1cd074a51a20da8aba18d1dbebbc862ded42435e92476930d069896cff30eb414f727b89e001afa2fb8dc3436d75a4a6f26572504b192232ecb9f0c02411e52596bc5e9045",
		jumbledHex: "5139912fe8b95492c12731995a0f4478dbeb81ec36653a21bc80d673f3c6a0feef70b6c566f9d34bb726c098648382d105afb19b2b8486b73cbd47a17a0d2d1fd593b14bb9826c5d114b850c6f0cf3083a6f61e38e42713a37ef7997ebd2b376c8a410d797b3932e5a6e39e726b2894ce79604b4ae3c00acaea3be2c1dfe697fa644755102cf9ad78794d0594585494fe38ab56fa6ef3271a68a33481015adf3944c115311421a7dc3ce73ef2abf47e18a6aca7f9dd25a85ce8dbd6f1ad89c8d",
	},
	{
		name:       "len_193",
		normalHex:  "7e745939ffedbd12863ce71a02af117d417adb3d15cc54dcb1fce467500c6b8fb86b12b56da9c382857deecc40a98d5f2935395ee4762dd21afdbb5d47fa9a6dd984d567db2857b927b7fae2db587105415d4642789d38f50b8dbcc129cab3d17d19f3355bcf73cecb8cb8a5da01307152f13936a270572670dc82d39026c6cb4cd4b0f7f5aa2a4f5a5341ec5dd715406f2fdd2afa733f5f641c8c21862a1bafce2609d9eecfa158cfb5cd79f88008e315dc7d8388e76c1782fd2795d18a763624",
		jumbledHex: "1a52585e652da6ea46994954905cb79f55fca58171a4d7f773a57d23ed9ddec0c745ef0f4588fa7b2b68d69cdd25e5eb0e08c20523a3957171f1730ab0636faee75da2dc9e89562f0653d4e9422179286ae8305f01371f47ab16eed692c3895ce2fd655e4b19651c35d83c81894f687055b581114440646508e39a49b0d5a99004560af7367cc2738344d4e797a995ed66df72228e3d3746674337104700144c73b6db27d238c9e1770662feb0957d5028b5086f3839aacf275022dd7e7e983b6d",
	},
}

// Official Unified Address test vectors from:
// https://github.com/zcash/zcash-test-vectors/blob/master/test-vectors/json/unified_address.json
var officialUAVectors = []struct {
	name       string
	p2pkh      string
	sapling    string
	orchard    string
	unknownTC  uint64
	unknownHex string
	mainnetUA  string
}{
	{name: "acct_0_div_0", p2pkh: "7bb83570b8fae146e03c5331a020b1e0892f631d", sapling: "d8ef8293d26de832e7193f296ba1922d90f122c6135bc231eebd91efdb03b1a8606771cd4fd6480574d43e", orchard: "", unknownTC: 0, unknownHex: "", mainnetUA: "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vqcetkxf"},
	{name: "acct_1_div_3", p2pkh: "cad268758c5e71493066446b98e71df9d1d6a5ca", sapling: "9f6e0bf90a18fc0b9b83ae9f23ad4358648638482b5def8975635b66fd8a708335f9235a3186ec0f033f84", orchard: "cecbe5e689a453a3fe10ccf7617e6c1fb382819d7fc9200a1f42092ac84a30378f8c1fb90dff71a6d5042d", unknownTC: 0, unknownHex: "", mainnetUA: "u1pg2aaph7jp8rpf6yhsza25722sg5fcn3vaca6ze27hqjw7jvvhhuxkpcg0ge9xh6drsgdkda8qjq5chpehkcpxf87rnjryjqwymdheptpvnljqqrjqzjwkc2ma6hcq666kgwfytxwac8eyex6ndgr6ezte66706e3vaqrd25dzvzkc69kw0jgywtd0cmq52q5lkw6uh7hyvzjse8ksx"},
	{name: "acct_2_div_0", p2pkh: "", sapling: "88533c398a49c2513dc85162bf220abaf47dc983f14e908ddaaa7322dba16531bc62efe750fe575c8d149b", orchard: "953f3c78d103c32b60559299462ebb27348964b892acad10482fe502c99f0d524959ba7be4f188e3a27138", unknownTC: 0, unknownHex: "", mainnetUA: "u1ay3aawlldjrmxqnjf5medr5ma6p3acnet464ht8lmwplq5cd3ugytcmlf96rrmtgwldc75x94qn4n8pgen36y8tywlq6yjk7lkf3fa8wzjrav8z2xpxqnrnmjxh8tmz6jhfh425t7f3vy6p4pd3zmqayq49efl2c4xydc0gszg660q9p"},
	{name: "acct_3_div_0", p2pkh: "871a089d446268aa7ac03d2a6f60ae70808f3974", sapling: "", orchard: "31844683a07bf8e30057902b0d23e2b2ce9cad0b22190238ca4f329da92c7979052b00f735cb210671bdb0", unknownTC: 0, unknownHex: "", mainnetUA: "u1snf9yr883aj2hm8pksp9aymnqdwzy42rpzuffevj35hhxeckays5pcpeq7vy2mtgzlcuc4mnh9443qnuyje0yx6h59angywka4v2ap6kchh2j96ezf9w0c0auyz3wwts2lx5gmk2sk9"},
	{name: "acct_6_div_0", p2pkh: "06974d8bcd8ba8ef89ce36a653d93868251c2e3d", sapling: "", orchard: "3c40246912b6efefab9a55244ac2c174e1a9f8c0bc0fd526933963c6ecb9b84ec8b0f6b40dc858fa23c72b", unknownTC: 65532, unknownHex: "d56a1d62f5a8d7551db5fd9313e8c7203d996af7d477083756d59af80d06a745f44ab023752cb5b406ed8985e18130ab33362697b0e4e4c763ccb8f676495c222f7fba1e31defa3d5a57efc2e1e9b01a035587d5fb1a38e01d94903d3c3e0ad3360c1d3710acd20b183e31d49f25c9a138f49b1a537edcf04be34a9851a7af9db6990ed83dd64af3597c04323ea51b0052ad8084a8b9da948d320dadd64f5431e61ddf658d24ae67c22c8d13", mainnetUA: "u1en8ysypun4gdkdnu8zqqg6k73ankr9ffwfzg08wtzg9z939w0wupewemfrc8a630e8gc4uqucym0l4v44fszy3et4veyypt3jsyp0whfpfsn2lw30kj8nepe6wvvasf00wklh85u9v8glqndupmamk9z2ja9sanf70pp4yxvkt3dmyzxa0kkhv2c9pxmkghrxqk0590azvya3nzrtevj449nu3laskrhf7c7nj9cyw7ty38mccg4znrr876guu6pzndx7ngwzhmlsn8d89saf5araaacrhr9958xr6z23mj4qtzzn98whdpu8u7n8fhf5d2vypljda62q73du44sf0e0kxmq3gvgkta0qqgq9w6r403gc5jz2any02etmwlttkv84hgh95czhdf2jugk3u36ke0kchcthg240"},
	{name: "acct_7_div_1", p2pkh: "", sapling: "da2672c010f7364df6fad49dd39be0e4d4be73c45e239448fcc385cc68094bf36ddbc4ec0219b567955556", orchard: "", unknownTC: 65533, unknownHex: "d17d19f3355bcf73cecb8cb8a5da01307152f13936a270572670dc82d39026c6cb4cd4b0f7f5aa2a4f5a5341ec5dd715406f2fdd2afa733f5f641c8c21862a1bafce2609d9eecfa158cfb5cd79f88008e315dc7d8388e76c1782fd2795d18a763624c25fa959cc97489ce75745824b77868c53239cfbdf73ca", mainnetUA: "u1sem2gcey0emntrvxyjv8hyhq0w5fr4sxaj3cppgrfqgg6laydh8m78gy2cw2p54zzak3alnnsx4xjuhazpkrfcd90wl0c7ldj6y095hh5j6j2evry9vg5jqp4dyqpwqeryu7pes4sxyyyqwn6egs5daxk4473v9xpgzrwv5n0tvs93nlj4xpphq4vs2w8um9ph7zkte08t7fa509mnrt9apuhr22xq34mp2svjnq6rvfn0hg6lkehxtlj39vgjxjlkjfhx8rw2f02ckq8k5szcxsnhkgr2cqlmf2udl2gqdqr5t6"},
	{name: "acct_9_div_0", p2pkh: "", sapling: "", orchard: "e340636542ece1c81285ed4eab448adbb5a8c0f4d386eeff337e88e6915f6c3ec1b6ea835a88d56612d2bd", unknownTC: 0, unknownHex: "", mainnetUA: "u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0"},
	{name: "acct_10_div_0", p2pkh: "", sapling: "99ae333db1074fca1a6a94bed3ea548c1db2512dfbe75af9e84c162260b4813bb6bdb4443969daa5713ff1", orchard: "cdf7fed0d0822fd849cffb20a4d5ee701ad8141e66d81ddfabf87875117c05092240603c546b8dc187cd8c", unknownTC: 65532, unknownHex: "657b43ee8da645443814cc7329f3e9b4e54c236c29af3923101756d9fa4bd0f7d2ddaacb6b0f86a2658e0a07a05ac5b950051cd24c47a88d13d659ba2a46ca1830816d09cd7646f76f716abec5de", mainnetUA: "u1xdrenc94696j8clxa2xnkdg8xd5t3y8s24urctyxu87vggv0u46qr4lkpnh7gqqdev9wwugt6xkv8c8du8ufhfl8nfjnzusf6cw20wpm85hlshmnmj2lkyhka9rua7qw7kr0xeajk7y2rlsuwl6z6l5l3wq3v6rrqt9e8zy7sc7pww45jznrj4xy6h9rp4kjy5xtl5upr30u4cyk58kv3t80k3p8w97k3e345h7avmjylxakx6sgyk5ss8th5kqay50ewav62eeep7tghzejaflsdstpwz55haex398jqpq27007me2"},
	{name: "acct_11_div_0", p2pkh: "294dbb37edd92ce046e266e22b0ed530a44b79c7", sapling: "", orchard: "24fd59f32b2d39dde66e46c39206a31bc04fa5c6847976ea6bbd3163ee14f58f584acc131479ea558d3f84", unknownTC: 65531, unknownHex: "2fe806b94569cd4059f396bf29b99d0a40e5e1711ca944f72d436a102fca4b97693da0b086fe9d2e7162470d02e0f05d4bec9512bfb3f38327296efaa74328b118c27402c70c3a90b49ad4bbc68e37c0aa7d9b3fe17799d73b841e751713a02943905aae0803fd69442eb7681ec2a05600054e92eed555028f21b6a155268a2dd6640a69301a52a38d4d9f9f957ae35af7167118141ce4c9be0a6a492fe79f1581a155fa3a2b9dafd82e650b386ad3a08cb6b83131ac300b0846354a7eef9c410e4b62c47c5426907dfc6685c5c99b7141ac626ab4761fd3f41e728e1a28f89db89f", mainnetUA: "u1tqx832p4wsfe9pd67ggm3qsmfuvdhqvw2259y7uwug7y0lpeu87fmgpqh3zmamex3fzs0d4ct4hhsg2csj5z0q5f3f7n656ap8e4nlng9c4440rz9s7ekxanfw6g84f7vu82fumtmlz3vstl2a9ufa0970k4knsz2wpsjt2xycqeay76pt4fx3ak9y7mps2q6qe2n2h7wkakxr7xu6vd36zhhzgln7ttmrzc0f9ye3jmyu2pp8l8rect87lfxj2fgckcwz3svdx70a947fz04kgu7e907enzrk676zdkdmuyw2kyrclkmj62kmyy2rjetpus7knmxfuu7z0m63uwfhdynhuu3yrjqu5y089v8zwnh60mw5ngc0kszdjmc339fk9mjn396m5ekv7h7td7fa0u9097xph3y5vth9af4sw6ykxdms84wr544mxxqtmgj027d9e8rnlrazge0kwyydyhder3chwhmaqjk9skuxgxzternw4xx962qed"},
	{name: "acct_12_div_0", p2pkh: "", sapling: "", orchard: "6ed96d65379d5ece656901f5cb20cf554ce18600d4a1edcf6812f4459d7ff73cf2b88cd8476b75e8c08d28", unknownTC: 65535, unknownHex: "34d6e84bf59c1e04619a7c23a996941d889e4622a9b9b1d59d5e319094318cd405ba27b7e2c084762d31453ec4549a4d97729d033460fcf89d6494f2ffd789e98082ea5ce9534b3acd60fe49e37e4f666931677319ed89f85588741b3128901a93bd78e4be0225a9e2692c77c969ed0176bdf9555948cbd5a332d045de6ba6bf4490adfe7444cd467a09075417fcc0062e49f008c51ad4227439c1b4476ccd8e97862dab7be1e8d399c05ef27c6e22ee273e15786e394c8f1be31682a30147963ac8da8d41d804258426a3f70289b8ad19d8de13be4eebe3bd4c8a6f55d6e0c373", mainnetUA: "u1uehkuaq6rpfgt4ed5zpvhczg9apgpmyk5eq9qg23j8w7jxkhdnqzacte6gu8zgzfzgxy48ryzus3wnkhfxrxmlhs34xde3f34uxcnv3y6dsgj288vu56xs9f6ghvqsgkhuwtz4kkfxj8pa27v5p3ttlst340zvwx9nj6s0zw8p3wwk3zh37dwc7znqz52gj2fpaapzxzyagah0aeyxwa9fxxvyyj6w989v96ymsgf7s8s6ej9346p60fcjzzynvf9rmxevumdvt8l9mvhdfz4u5j4h7e0zjr2sde7fu7z9s02447qg6qzllm22egnx6ej6qczkkk2ygvpy08un9ggp853sddp6vskrlar6sygxec5f6c2t2eu9zmc728esy4sj9z853gxuplr6hw7lpcwzk20d85vuflnhlfv8nr3020r0v9z83ryudsyjv66rttxq2cscqlrdxakrmpjptzcf"},
	{name: "acct_15_div_0", p2pkh: "", sapling: "eee19641bc6b802f353eb793f728b17a277ef0358696a24a7122bc56537b229647f3810d27ce45227c6f39", orchard: "", unknownTC: 0, unknownHex: "", mainnetUA: "u187vrwl4ampyxd5m6aj38n4ndkmj8v6gs97hkt23aps3sn5k89a0gk2smluexgdprcrtm56ezc5c7tjwlrnnl79tjtrxmqd42c5mpyz7g"},
}

type tlvItem struct {
	tc  uint64
	val []byte
}

func appendCompactSize(dst []byte, v uint64) []byte {
	switch {
	case v < 253:
		return append(dst, byte(v))
	case v <= 0xffff:
		dst = append(dst, 253)
		var buf [2]byte
		binary.LittleEndian.PutUint16(buf[:], uint16(v))
		return append(dst, buf[:]...)
	case v <= 0xffffffff:
		dst = append(dst, 254)
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], uint32(v))
		return append(dst, buf[:]...)
	default:
		dst = append(dst, 255)
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], v)
		return append(dst, buf[:]...)
	}
}

func encodeTestUnified(t *testing.T, hrp string, items []tlvItem) string {
	t.Helper()
	var plain []byte
	for _, item := range items {
		plain = appendCompactSize(plain, item.tc)
		plain = appendCompactSize(plain, uint64(len(item.val)))
		plain = append(plain, item.val...)
	}
	pad := hrpPadding16(hrp)
	plain = append(plain, pad[:]...)

	jumbled, err := F4Jumble(plain)
	if err != nil {
		t.Fatalf("F4Jumble failed: %v", err)
	}
	data5, err := convertBits(jumbled, 8, 5, true)
	if err != nil {
		t.Fatalf("convertBits failed: %v", err)
	}
	addr, err := bech32Encode(hrp, data5, encodingBech32m)
	if err != nil {
		t.Fatalf("bech32Encode failed: %v", err)
	}
	return addr
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func TestOfficialF4JumbleVectors(t *testing.T) {
	for _, tc := range officialF4JumbleVectors {
		t.Run(tc.name, func(t *testing.T) {
			normal := mustHex(t, tc.normalHex)
			wantJumbled := mustHex(t, tc.jumbledHex)

			gotJumbled, err := F4Jumble(normal)
			if err != nil {
				t.Fatalf("F4Jumble: %v", err)
			}
			if !bytes.Equal(gotJumbled, wantJumbled) {
				t.Fatalf("F4Jumble mismatch:\ngot:  %x\nwant: %x", gotJumbled, wantJumbled)
			}

			gotNormal, err := F4JumbleInv(wantJumbled)
			if err != nil {
				t.Fatalf("F4JumbleInv: %v", err)
			}
			if !bytes.Equal(gotNormal, normal) {
				t.Fatalf("F4JumbleInv mismatch:\ngot:  %x\nwant: %x", gotNormal, normal)
			}
		})
	}

	// Length bounds & multi-block (>256 G blocks) round-trip
	for _, n := range []int{0, 47, F4JumbleMaxLen + 1} {
		if _, err := F4Jumble(make([]byte, n)); err == nil {
			t.Fatalf("expected F4Jumble to reject length %d", n)
		}
		if _, err := F4JumbleInv(make([]byte, n)); err == nil {
			t.Fatalf("expected F4JumbleInv to reject length %d", n)
		}
	}

	big := make([]byte, 257*64+1)
	for i := range big {
		big[i] = byte(i * 31)
	}
	jBig, err := F4Jumble(big)
	if err != nil {
		t.Fatalf("F4Jumble(big): %v", err)
	}
	rtBig, err := F4JumbleInv(jBig)
	if err != nil {
		t.Fatalf("F4JumbleInv(big): %v", err)
	}
	if !bytes.Equal(rtBig, big) {
		t.Fatal("F4Jumble big round-trip mismatch")
	}
}

func TestOfficialZIP316UnifiedAddressVectors(t *testing.T) {
	for _, tc := range officialUAVectors {
		t.Run(tc.name, func(t *testing.T) {
			// 1. ValidateTestnetAddress must reject mainnet u1... address.
			if _, err := ValidateTestnetAddress(tc.mainnetUA); err == nil {
				t.Fatalf("expected ValidateTestnetAddress to reject mainnet UA %s", tc.mainnetUA)
			}

			// 2. Decode official mainnet UA with internal decoder ("u").
			parsedMainnet, err := decodeUnifiedAddress(tc.mainnetUA, "u")
			if err != nil {
				t.Fatalf("decodeUnifiedAddress(%s): %v", tc.name, err)
			}

			var expectedType ReceiverType
			var expectedRaw []byte
			if tc.orchard != "" {
				expectedType = ReceiverOrchard
				expectedRaw = mustHex(t, tc.orchard)
			} else {
				expectedType = ReceiverSapling
				expectedRaw = mustHex(t, tc.sapling)
			}

			if parsedMainnet.PaidReceiverType != expectedType {
				t.Fatalf("paid receiver type = %q, want %q", parsedMainnet.PaidReceiverType, expectedType)
			}
			if !bytes.Equal(parsedMainnet.PaidReceiverRaw, expectedRaw) {
				t.Fatalf("paid receiver raw mismatch")
			}
			if !parsedMainnet.HasShielded {
				t.Fatal("expected HasShielded = true")
			}

			// 3. Re-encode with testnet HRP "utest" and validate through ValidateTestnetAddress.
			var items []tlvItem
			if tc.p2pkh != "" {
				items = append(items, tlvItem{tc: typecodeP2PKH, val: mustHex(t, tc.p2pkh)})
			}
			if tc.sapling != "" {
				items = append(items, tlvItem{tc: typecodeSapling, val: mustHex(t, tc.sapling)})
			}
			if tc.orchard != "" {
				items = append(items, tlvItem{tc: typecodeOrchard, val: mustHex(t, tc.orchard)})
			}
			if tc.unknownTC != 0 {
				items = append(items, tlvItem{tc: tc.unknownTC, val: mustHex(t, tc.unknownHex)})
			}

			testnetUA := encodeTestUnified(t, "utest", items)
			if len(testnetUA) > MaxAddressLen {
				// e.g. acct_11_div_0 becomes 513 chars with "utest" HRP and must be rejected by 512-char bound.
				if _, err := ValidateTestnetAddress(testnetUA); err == nil {
					t.Fatalf("expected >512 char testnet UA (%d chars) to be rejected", len(testnetUA))
				}
				return
			}

			parsedTestnet, err := ValidateTestnetAddress(testnetUA)
			if err != nil {
				t.Fatalf("ValidateTestnetAddress(%s): %v", testnetUA, err)
			}
			if parsedTestnet.Normalized != testnetUA {
				t.Fatalf("Normalized = %q, want %q", parsedTestnet.Normalized, testnetUA)
			}
			if parsedTestnet.PaidReceiverType != expectedType {
				t.Fatalf("testnet paid receiver type = %q, want %q", parsedTestnet.PaidReceiverType, expectedType)
			}
			if !bytes.Equal(parsedTestnet.PaidReceiverRaw, expectedRaw) {
				t.Fatal("testnet paid receiver raw mismatch")
			}
		})
	}
}

func TestUnifiedAddressNegativeVectors(t *testing.T) {
	p2pkh := bytes.Repeat([]byte{0x11}, 20)
	p2sh := bytes.Repeat([]byte{0x22}, 20)
	sapling := bytes.Repeat([]byte{0x33}, 43)
	orchard := bytes.Repeat([]byte{0x44}, 43)

	validUA := encodeTestUnified(t, "utest", []tlvItem{
		{tc: typecodeP2PKH, val: p2pkh},
		{tc: typecodeOrchard, val: orchard},
	})

	t.Run("valid_above_90_chars", func(t *testing.T) {
		if len(validUA) <= 90 {
			t.Fatalf("expected UA > 90 chars, got %d", len(validUA))
		}
		if _, err := ValidateTestnetAddress(validUA); err != nil {
			t.Fatalf("unexpected error for >90 char UA: %v", err)
		}
	})

	t.Run("uppercase_and_mixed_case_rejected", func(t *testing.T) {
		if _, err := ValidateTestnetAddress(strings.ToUpper(validUA)); err == nil {
			t.Fatal("expected all-uppercase UA to be rejected")
		}
		mixed := strings.ToUpper(validUA[:10]) + validUA[10:]
		if _, err := ValidateTestnetAddress(mixed); err == nil {
			t.Fatal("expected mixed-case UA to be rejected")
		}
	})

	t.Run("bech32_instead_of_bech32m_rejected", func(t *testing.T) {
		_, data5, _, err := bech32DecodeStrictLower(validUA)
		if err != nil {
			t.Fatal(err)
		}
		badChecksum, err := bech32Encode("utest", data5, encodingBech32)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateTestnetAddress(badChecksum); err == nil {
			t.Fatal("expected Bech32-checksum UA to be rejected")
		}
	})

	t.Run("transparent_only_ua_rejected", func(t *testing.T) {
		// Pad with experimental item to meet >=48 byte F4Jumble minimum without shielded receiver.
		tpOnly := encodeTestUnified(t, "utest", []tlvItem{
			{tc: typecodeP2PKH, val: p2pkh},
			{tc: 0xFFFA, val: bytes.Repeat([]byte{0xaa}, 20)},
		})
		if _, err := ValidateTestnetAddress(tpOnly); err == nil {
			t.Fatal("expected transparent-only UA to be rejected")
		}
	})

	t.Run("p2pkh_and_p2sh_combo_rejected", func(t *testing.T) {
		both := encodeTestUnified(t, "utest", []tlvItem{
			{tc: typecodeP2PKH, val: p2pkh},
			{tc: typecodeP2SH, val: p2sh},
			{tc: typecodeOrchard, val: orchard},
		})
		if _, err := ValidateTestnetAddress(both); err == nil {
			t.Fatal("expected UA with both P2PKH and P2SH to be rejected")
		}
	})

	t.Run("out_of_order_typecodes_rejected", func(t *testing.T) {
		ooo := encodeTestUnified(t, "utest", []tlvItem{
			{tc: typecodeOrchard, val: orchard},
			{tc: typecodeSapling, val: sapling},
		})
		if _, err := ValidateTestnetAddress(ooo); err == nil {
			t.Fatal("expected out-of-order typecodes to be rejected")
		}
	})

	t.Run("duplicate_typecodes_rejected", func(t *testing.T) {
		dup := encodeTestUnified(t, "utest", []tlvItem{
			{tc: typecodeOrchard, val: orchard},
			{tc: typecodeOrchard, val: orchard},
		})
		if _, err := ValidateTestnetAddress(dup); err == nil {
			t.Fatal("expected duplicate typecode to be rejected")
		}
	})

	t.Run("invalid_receiver_lengths_rejected", func(t *testing.T) {
		badOrchard := encodeTestUnified(t, "utest", []tlvItem{
			{tc: typecodeOrchard, val: bytes.Repeat([]byte{0x44}, 42)},
		})
		if _, err := ValidateTestnetAddress(badOrchard); err == nil {
			t.Fatal("expected 42-byte orchard receiver to be rejected")
		}
		badP2PKH := encodeTestUnified(t, "utest", []tlvItem{
			{tc: typecodeP2PKH, val: bytes.Repeat([]byte{0x11}, 19)},
			{tc: typecodeOrchard, val: orchard},
		})
		if _, err := ValidateTestnetAddress(badP2PKH); err == nil {
			t.Fatal("expected 19-byte P2PKH receiver to be rejected")
		}
	})

	t.Run("metadata_and_must_understand_rejected", func(t *testing.T) {
		for _, tc := range []uint64{0xC0, 0xDF, 0xE0, 0xE1, 0xFC} {
			ua := encodeTestUnified(t, "utest", []tlvItem{
				{tc: typecodeOrchard, val: orchard},
				{tc: tc, val: []byte{1, 2, 3, 4}},
			})
			if _, err := ValidateTestnetAddress(ua); err == nil {
				t.Fatalf("expected metadata/MUST-understand typecode 0x%x to be rejected", tc)
			}
		}
	})

	t.Run("typecode_above_max_compact_size_rejected", func(t *testing.T) {
		var plain []byte
		plain = appendCompactSize(plain, typecodeOrchard)
		plain = appendCompactSize(plain, uint64(len(orchard)))
		plain = append(plain, orchard...)
		plain = appendCompactSize(plain, 0x02000001)
		plain = appendCompactSize(plain, 4)
		plain = append(plain, 1, 2, 3, 4)
		pad := hrpPadding16("utest")
		plain = append(plain, pad[:]...)
		jumbled, err := F4Jumble(plain)
		if err != nil {
			t.Fatal(err)
		}
		d5, err := convertBits(jumbled, 8, 5, true)
		if err != nil {
			t.Fatal(err)
		}
		ua, err := bech32Encode("utest", d5, encodingBech32m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateTestnetAddress(ua); err == nil {
			t.Fatal("expected typecode > 0x02000000 to be rejected")
		}
	})

	t.Run("non_canonical_compact_size_rejected", func(t *testing.T) {
		// Encode typecode 0x03 using non-canonical 3-byte 0xFD 0x03 0x00
		var plain []byte
		plain = append(plain, 253, 0x03, 0x00)
		plain = appendCompactSize(plain, uint64(len(orchard)))
		plain = append(plain, orchard...)
		pad := hrpPadding16("utest")
		plain = append(plain, pad[:]...)
		jumbled, err := F4Jumble(plain)
		if err != nil {
			t.Fatal(err)
		}
		d5, err := convertBits(jumbled, 8, 5, true)
		if err != nil {
			t.Fatal(err)
		}
		ua, err := bech32Encode("utest", d5, encodingBech32m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateTestnetAddress(ua); err == nil {
			t.Fatal("expected non-canonical CompactSize to be rejected")
		}
	})

	t.Run("wrong_hrp_padding_rejected", func(t *testing.T) {
		var plain []byte
		plain = appendCompactSize(plain, typecodeOrchard)
		plain = appendCompactSize(plain, uint64(len(orchard)))
		plain = append(plain, orchard...)
		badPad := hrpPadding16("u")
		plain = append(plain, badPad[:]...)
		jumbled, err := F4Jumble(plain)
		if err != nil {
			t.Fatal(err)
		}
		d5, err := convertBits(jumbled, 8, 5, true)
		if err != nil {
			t.Fatal(err)
		}
		ua, err := bech32Encode("utest", d5, encodingBech32m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateTestnetAddress(ua); err == nil {
			t.Fatal("expected mismatched HRP padding to be rejected")
		}
	})

	t.Run("short_payload_under_48_bytes_rejected", func(t *testing.T) {
		short := make([]byte, 47)
		d5, err := convertBits(short, 8, 5, true)
		if err != nil {
			t.Fatal(err)
		}
		ua, err := bech32Encode("utest", d5, encodingBech32m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateTestnetAddress(ua); err == nil {
			t.Fatal("expected <48 byte UA payload to be rejected")
		}
	})
}
