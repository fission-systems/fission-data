package main

import "fmt"

// Point is a small fixture type used to check runtime type metadata.
type Point struct {
	X, Y int64
	Name string
	Tag  string `json:"tag,omitempty"`
}

type Shape interface {
	Area() int64
}

func (p Point) Area() int64 { return p.X * p.Y }

func (p *Point) Move(dx int64) { p.X += dx }

type Pair struct {
	P Point
	N int
}

type Box[T any] struct {
	Value T
}

//go:noinline
func sum(a, b int) int { return a + b }

//go:noinline
func makePoint(x, y int64) Point {
	return Point{X: x, Y: y, Name: "point", Tag: "fixture"}
}

func main() {
	p := makePoint(3, 4)
	var shape Shape = p
	p.Move(1)
	pair := Pair{P: p, N: sum(7, 9)}
	box := Box[int]{Value: sum(1, 2)}
	fmt.Printf("%v %d %d %#v\n", shape.Area(), pair.N, box.Value, pair)
}
