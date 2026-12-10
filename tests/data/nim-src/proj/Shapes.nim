type
  Shape* = ref object of RootObj
  Square* = ref object of Shape
    side*: float

proc newSquare*(s: float): Square = Square(side: s)
method area*(s: Shape): float {.base.} = 0.0
method area*(s: Square): float = s.side * s.side
