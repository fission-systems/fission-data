// Owned Go vertical-slice fixture for FKB v2 (Apache-2.0).
// Covers structs, an interface, value and pointer receivers, a slice, a map and
// plain functions. The program prints the layout it observes, one
// `layout <type> <size> <align> <field>@<offset>...` line per type, which the
// pack builder compares with the runtime type metadata of the same binary.
package main

import (
	"fmt"
	"unsafe"
)

type Point struct {
	X, Y int64
	Name string
}

type Shape interface {
	Area() int64
}

type Pair struct {
	P     Point
	Items []int
	Index map[string]int
	S     Shape
}

//go:noinline
func (p Point) Area() int64 { return p.X * p.Y }

//go:noinline
func (p *Point) Move(dx int64) { p.X += dx }

//go:noinline
func sum(a, b int) int { return a + b }

//go:noinline
func makePoint(x, y int64) Point {
	return Point{X: x, Y: y, Name: "point"}
}

func main() {
	p := makePoint(3, 4)
	p.Move(1)
	pair := Pair{P: p, Items: []int{sum(7, 9)}, Index: map[string]int{p.Name: 1}, S: p}
	fmt.Println(pair.S.Area(), pair.Items[0], pair.Index["point"])
	fmt.Printf("%v %v\n", pair.P, pair)
	fmt.Printf("layout main.Point %d %d X@%d Y@%d Name@%d\n",
		unsafe.Sizeof(p), unsafe.Alignof(p),
		unsafe.Offsetof(p.X), unsafe.Offsetof(p.Y), unsafe.Offsetof(p.Name))
	fmt.Printf("layout main.Pair %d %d P@%d Items@%d Index@%d S@%d\n",
		unsafe.Sizeof(pair), unsafe.Alignof(pair),
		unsafe.Offsetof(pair.P), unsafe.Offsetof(pair.Items),
		unsafe.Offsetof(pair.Index), unsafe.Offsetof(pair.S))
}
