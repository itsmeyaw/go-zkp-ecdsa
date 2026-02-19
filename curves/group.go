/*
 * Copyright 2026 Yudhistira Arief Wibowo
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package curves

import (
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
)

// ------------------------
// Group
// ------------------------

type Group interface {
	Name() string
	Order() *big.Int
	P() *big.Int

	Identity() Point
	Generator() Point
	IsOnGroup(Point) bool
	SizePointBytes() int
	DeserializePoint([]byte) (Point, error)
	Eq(Group) bool

	NewScalar(*big.Int) *Scalar
	RandomScalar() *Scalar
	DeserializeScalar([]byte) (*Scalar, error)

	AssertCompatPoint(Point) error
	AssertCompatScalar(*Scalar) error
}

type BaseGroup struct {
	name  string
	order *big.Int
	p     *big.Int
}

func NewBaseGroup(name string, order, p *big.Int) *BaseGroup {
	return &BaseGroup{
		name:  name,
		order: order,
		p:     p,
	}
}

func (g *BaseGroup) Name() string {
	return g.name
}

func (g *BaseGroup) Order() *big.Int {
	return new(big.Int).Set(g.order)
}

func (g *BaseGroup) P() *big.Int {
	return new(big.Int).Set(g.p)
}

func (g *BaseGroup) Eq(other Group) bool {
	if other == nil {
		return false
	}
	return g.Name() == other.Name()
}

func (g *BaseGroup) NewScalar(k *big.Int) *Scalar {
	panic("NewScalar must be implemented by specific group")
}

func (g *BaseGroup) RandomScalar() *Scalar {
	k, err := randIntBelow(g.Order())
	if err != nil {
		panic("Failed to generate random scalar: " + err.Error())
	}
	return g.NewScalar(k)
}

func (g *BaseGroup) DeserializeScalar(b []byte) (*Scalar, error) {
	k := new(big.Int).SetBytes(b)
	if k.Sign() < 0 || k.Cmp(g.order) >= 0 {
		return nil, errors.New("scalar out of range")
	}
	return g.NewScalar(k), nil
}

func randIntBelow(n *big.Int) (*big.Int, error) {
	if n.Sign() <= 0 {
		return nil, errors.New("n must be > 0")
	}
	return rand.Int(rand.Reader, n)
}

// ------------------------
// Point
// ------------------------

type Point interface {
	Group() Group
	IsIdentity() bool
	Eq(Point) bool
	Neg() Point
	Dbl() Point
	Add(Point) (*Point, error)
	Sub(Point) (*Point, error)
	Mul(*Scalar) (*Point, error)
	DblMul(*Scalar, Point, *Scalar) (*Point, error)

	ToAffine() (x, y *big.Int, err error)
	Serialize() []byte
}

// Helpers

func unwrapPoint(p *Point) (Point, error) {
	if p == nil {
		return nil, errors.New("point is nil")
	}
	return *p, nil
}

func PointSub(p Point, q Point) (Point, error) {
	if err := p.Group().AssertCompatPoint(q); err != nil {
		return nil, err
	}
	res, err := p.Add(q.Neg())
	if err != nil {
		return nil, err
	}
	return unwrapPoint(res)
}

func PointMul(p Point, s *Scalar) (Point, error) {
	if err := p.Group().AssertCompatScalar(s); err != nil {
		return nil, err
	}

	khex := strings.ToLower(s.Base16())
	digits := []byte("0123456789abcdef")

	mults := make(map[byte]Point, 16)
	curr := p.Group().Identity()
	for _, d := range digits {
		mults[d] = curr
		next, err := curr.Add(p)
		if err != nil {
			return nil, err
		}
		curr, err = unwrapPoint(next)
		if err != nil {
			return nil, err
		}
	}

	q := p.Group().Identity()
	for i := 0; i < len(khex); i++ {
		// q = q * 16 via 4 doubles
		q = q.Dbl().Dbl().Dbl().Dbl()
		next, err := q.Add(mults[khex[i]])
		if err != nil {
			return nil, err
		}
		q, err = unwrapPoint(next)
		if err != nil {
			return nil, err
		}
	}
	return q, nil
}

func PointDblMul(p1 Point, s1 *Scalar, p2 Point, s2 *Scalar) (Point, error) {
	g := p1.Group()
	if err := g.AssertCompatScalar(s1); err != nil {
		return nil, err
	}
	if err := g.AssertCompatScalar(s2); err != nil {
		return nil, err
	}
	if err := g.AssertCompatPoint(p2); err != nil {
		return nil, err
	}

	digits := []byte("0123456789abcdef")
	mult1 := make(map[byte]Point, 16)
	mult2 := make(map[byte]Point, 16)

	curr1 := g.Identity()
	curr2 := g.Identity()
	for _, d := range digits {
		mult1[d] = curr1
		mult2[d] = curr2
		next1, err := curr1.Add(p1)
		if err != nil {
			return nil, err
		}
		curr1, err = unwrapPoint(next1)
		if err != nil {
			return nil, err
		}
		next2, err := curr2.Add(p2)
		if err != nil {
			return nil, err
		}
		curr2, err = unwrapPoint(next2)
		if err != nil {
			return nil, err
		}
	}

	k1 := strings.ToLower(s1.Base16())
	k2 := strings.ToLower(s2.Base16())
	if len(k1) < len(k2) {
		k1 = strings.Repeat("0", len(k2)-len(k1)) + k1
	}
	if len(k2) < len(k1) {
		k2 = strings.Repeat("0", len(k1)-len(k2)) + k2
	}

	q := g.Identity()
	for i := 0; i < len(k1); i++ {
		q = q.Dbl().Dbl().Dbl().Dbl()
		next1, err := q.Add(mult1[k1[i]])
		if err != nil {
			return nil, err
		}
		q, err = unwrapPoint(next1)
		if err != nil {
			return nil, err
		}
		next2, err := q.Add(mult2[k2[i]])
		if err != nil {
			return nil, err
		}
		q, err = unwrapPoint(next2)
		if err != nil {
			return nil, err
		}
	}
	return q, nil
}

// ------------------------
// Scalar
// ------------------------

type Scalar struct {
	group Group
	k     *big.Int
}

func (s *Scalar) Group() Group {
	return s.group
}

func (s *Scalar) Big() *big.Int {
	s.reduce()
	return s.k
}

func (s *Scalar) String() string {
	s.reduce()
	return "0x" + s.Base16()
}

func (s *Scalar) Bits() string {
	s.reduce()
	return s.k.Text(2)
}

func (s *Scalar) Base16() string {
	s.reduce()
	return s.k.Text(16)
}

func (s *Scalar) Eq(other *Scalar) bool {
	s.reduce()
	other.reduce()
	return s.group.Eq(other.group) && s.k.Cmp(other.k) == 0
}

func (s *Scalar) Neg() *Scalar {
	s.reduce()
	return s.group.NewScalar(new(big.Int).Neg(s.k))
}

func (s *Scalar) Add(other *Scalar) (*Scalar, error) {
	if err := s.group.AssertCompatScalar(other); err != nil {
		return nil, err
	}
	return s.group.NewScalar(new(big.Int).Add(s.k, other.k)), nil
}

func (s *Scalar) Sub(other *Scalar) (*Scalar, error) {
	if err := s.group.AssertCompatScalar(other); err != nil {
		return nil, err
	}
	return s.group.NewScalar(new(big.Int).Sub(s.k, other.k)), nil
}

func (s *Scalar) Mul(other *Scalar) (*Scalar, error) {
	if err := s.group.AssertCompatScalar(other); err != nil {
		return nil, err
	}
	return s.group.NewScalar(new(big.Int).Mul(s.k, other.k)), nil
}

func (s *Scalar) IsOne() bool {
	s.reduce()
	return s.k.Cmp(big.NewInt(1)) == 0
}

func (s *Scalar) IsZero() bool {
	s.reduce()
	return s.k.Sign() == 0
}

func (s *Scalar) Cmp(other *Scalar) (int, error) {
	if err := s.group.AssertCompatScalar(other); err != nil {
		return 0, err
	}
	s.reduce()
	other.reduce()
	return s.k.Cmp(other.k), nil
}

func (s *Scalar) reduce() {
	if s == nil || s.group == nil || s.k == nil {
		return
	}

	s.k = posMod(s.k, s.group.Order())
}

func posMod(x, m *big.Int) *big.Int {
	if m.Sign() <= 0 {
		panic("Modulus must be positive")
	}

	r := new(big.Int).Mod(new(big.Int).Set(x), m)

	if r.Sign() < 0 {
		r.Add(r, m)
	}

	return r
}
