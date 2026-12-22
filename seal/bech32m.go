package seal

import (
	"errors"
	"strings"
)

const (
	keyHRP                      = "keiseal"
	hybridPublicKeySize         = 1184 + 65 // ML-KEM-768 encapsulation key plus uncompressed P-256 point.
	hybridKeyEncodedSize        = len(keyHRP) + 1 + (hybridPublicKeySize*8+4)/5 + 6
	bech32mConstant      uint32 = 0x2bc830a3
	bech32Charset               = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

var bech32Reverse = func() [128]int8 {
	var table [128]int8
	for i := range table {
		table[i] = -1
	}
	for i, c := range bech32Charset {
		table[c] = int8(i)
	}
	return table
}()

func encodeBech32m(hrp string, payload []byte) (string, error) {
	words, err := convertBits(payload, 8, 5, true)
	if err != nil {
		return "", err
	}
	return encodeBech32mWords(hrp, words), nil
}

func encodeBech32mWords(hrp string, words []byte) string {
	values := append(hrpExpand(hrp), words...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	polymod := bech32Polymod(values) ^ bech32mConstant
	var out strings.Builder
	out.Grow(len(hrp) + 1 + len(words) + 6)
	out.WriteString(hrp)
	out.WriteByte('1')
	for _, value := range words {
		out.WriteByte(bech32Charset[value])
	}
	for i := 0; i < 6; i++ {
		out.WriteByte(bech32Charset[(polymod>>uint(5*(5-i)))&31])
	}
	return out.String()
}

func decodeBech32m(encoded, expectedHRP string) ([]byte, error) {
	if encoded == "" || strings.ToLower(encoded) != encoded {
		return nil, errors.New("recipient key must use lowercase Bech32m")
	}
	separator := strings.LastIndexByte(encoded, '1')
	if separator < 1 || separator+7 > len(encoded) {
		return nil, errors.New("malformed Bech32m recipient key")
	}
	hrp := encoded[:separator]
	if hrp != expectedHRP {
		return nil, errors.New("wrong Bech32m recipient key HRP")
	}
	words := make([]byte, len(encoded)-separator-1)
	for i, char := range encoded[separator+1:] {
		if char >= 128 || bech32Reverse[char] < 0 {
			return nil, errors.New("invalid Bech32m recipient key charset")
		}
		words[i] = byte(bech32Reverse[char])
	}
	if bech32Polymod(append(hrpExpand(hrp), words...)) != bech32mConstant {
		return nil, errors.New("invalid Bech32m recipient key checksum")
	}
	return convertBits(words[:len(words)-6], 5, 8, false)
}

func hrpExpand(hrp string) []byte {
	values := make([]byte, 0, len(hrp)*2+1)
	for _, char := range hrp {
		values = append(values, byte(char)>>5)
	}
	values = append(values, 0)
	for _, char := range hrp {
		values = append(values, byte(char)&31)
	}
	return values
}

func bech32Polymod(values []byte) uint32 {
	generators := [...]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	checksum := uint32(1)
	for _, value := range values {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ uint32(value)
		for i, generator := range generators {
			if (top>>uint(i))&1 != 0 {
				checksum ^= generator
			}
		}
	}
	return checksum
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var accumulator uint32
	var bits uint
	maxValue := uint32(1<<toBits) - 1
	maxAccumulator := uint32(1<<(fromBits+toBits-1)) - 1
	out := make([]byte, 0, (len(data)*int(fromBits)+int(toBits)-1)/int(toBits))
	for _, value := range data {
		if uint32(value)>>fromBits != 0 {
			return nil, errors.New("invalid Bech32m data value")
		}
		accumulator = (accumulator<<fromBits | uint32(value)) & maxAccumulator
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte(accumulator>>bits&maxValue))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte(accumulator<<(toBits-bits)&maxValue))
		}
	} else if bits >= fromBits || accumulator<<(toBits-bits)&maxValue != 0 {
		return nil, errors.New("non-canonical Bech32m padding")
	}
	return out, nil
}
