package captcha

import (
	"encoding/json"
	"strings"
)

// 服务端答案的解码规则：严格、按子类型、零值不可信。
//
// 这里曾经是零解题漏洞的根因：json.Unmarshal 会静默忽略未知字段，于是
// 一张 slide 挑战的答案若是别的子类型的载荷（{"points":...} / {"angle":90}），
// 会被解成 slideAnswer{0,0,0,0}，随后 slide.Validate(0,0,0,0,12) 恰好返回 true。
// 因此答案解码有两条硬约束：
//  1. 未知字段即类型不符（DisallowUnknownFields），绝不「忽略多余字段继续」；
//  2. 每种答案必须自证完整（valid()），零值答案一律判负而不是交给容差判定。

// decodeAnswer 严格解码服务端答案：出现该子类型不认识的字段即失败。
func decodeAnswer[T any](raw string) (T, error) {
	var out T
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, err
	}
	return out, nil
}
