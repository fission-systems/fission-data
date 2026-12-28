// Owned C++ vertical-slice fixture for FKB v2 (Apache-2.0).
// Covers a struct, a virtual class (vtable/RTTI), a template instance, RAII and
// plain functions. The program prints the layout it observes, one
// `layout <type> <size> <align> <field>@<offset>...` line per type, which the
// pack builder compares with the debug information of the same binary.

#include <cstddef>
#include <cstdint>
#include <cstdio>

struct Point {
    std::int64_t x;
    std::int64_t y;
    std::int32_t tag;
};

class Shape {
public:
    virtual ~Shape() = default;
    virtual std::int64_t area() const = 0;
};

class Rect final : public Shape {
public:
    Point origin;
    std::int64_t w;
    std::int64_t h;

    __attribute__((noinline)) Rect(Point o, std::int64_t width, std::int64_t height)
        : origin(o), w(width), h(height) {}

    __attribute__((noinline)) std::int64_t area() const override { return w * h; }
};

template <typename T>
struct Box {
    T value;
    explicit Box(T v) : value(v) {}
    __attribute__((noinline, noclone)) T get() const { return value; }
};

struct ScopedCounter {
    int* counter;
    explicit ScopedCounter(int* c) : counter(c) { ++(*counter); }
    ~ScopedCounter() { --(*counter); }
    ScopedCounter(const ScopedCounter&) = delete;
    ScopedCounter& operator=(const ScopedCounter&) = delete;
};

__attribute__((noinline)) int fkb_cpp_sum(int a, int b) { return a + b; }

__attribute__((noinline)) Point fkb_cpp_make_point(std::int64_t x, std::int64_t y) {
    return Point{x, y, 7};
}

__attribute__((noinline)) std::int64_t fkb_cpp_shape_area(const Shape& s) {
    return s.area();
}

// The offset of a member, taken from the addresses of a live object.
template <typename T, typename M>
static std::size_t offset_in(const T& object, const M& member) {
    return static_cast<std::size_t>(reinterpret_cast<const char*>(&member) -
                                    reinterpret_cast<const char*>(&object));
}

int main() {
    int active = 0;
    {
        ScopedCounter guard(&active);
        Point p = fkb_cpp_make_point(3, 4);
        Rect r(p, 5, 6);
        Box<int> b(fkb_cpp_sum(7, 9));
        std::printf("area=%lld sum=%d box=%d active=%d\n",
                    static_cast<long long>(fkb_cpp_shape_area(r)), fkb_cpp_sum(1, 2), b.get(),
                    active);
        std::printf("layout Point %zu %zu x@%zu y@%zu tag@%zu\n", sizeof(Point), alignof(Point),
                    offset_in(p, p.x), offset_in(p, p.y), offset_in(p, p.tag));
        std::printf("layout Rect %zu %zu origin@%zu w@%zu h@%zu\n", sizeof(Rect), alignof(Rect),
                    offset_in(r, r.origin), offset_in(r, r.w), offset_in(r, r.h));
        std::printf("layout Box<int> %zu %zu value@%zu\n", sizeof(Box<int>), alignof(Box<int>),
                    offset_in(b, b.value));
    }
    return active == 0 ? 0 : 1;
}
