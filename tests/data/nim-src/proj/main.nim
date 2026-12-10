# Fixture program for the nim-recover tests: procedure names with operators,
# setters, closures, iterators, methods, exceptions and non-ASCII identifiers;
# string literals (with escapes and an embedded NUL); an object hierarchy for
# run-time type information; modules in a subdirectory, with an upper-case
# name and from a nimble-style package directory.
import std/[strutils, tables, os]
import lib/util2
import Shapes
import fakepkg

type
  Animal* = ref object of RootObj
    name*: string
    legs*: int
  Dog* = ref object of Animal
    breedName: string
  Color* = enum
    cRed = "red", cGreen = "green", cBlue = "blue"
  ParseFailure* = object of ValueError
    code*: int

proc `$`*(a: Animal): string = "Animal(" & a.name & ")"
proc `==`*(a, b: Dog): bool = a.breedName == b.breedName
proc `[]`*(d: Dog, i: int): char = d.breedName[i]
proc breed*(d: Dog): string = d.breedName
proc `breed=`*(d: Dog, v: string) = d.breedName = v & "!"
proc `<=>`*(a, b: int): int = cmp(a, b)
method speak*(a: Animal): string {.base.} = "..."
method speak*(d: Dog): string = "Woof from " & d.breedName
proc greet*(name: string): string = "Hello, " & name & "!"

proc makeCounter*(): proc (): int =
  var c = 0
  result = proc (): int =
    inc c
    c

iterator countTo*(n: int): int =
  var i = 0
  while i < n:
    yield i
    inc i

proc failing*(x: string) =
  raise newException(ParseFailure, "cannot parse: " & x)

proc unicodeNamé*(x: int): int = x * 2
proc 字*(): string = "kanji"
proc exportedProc*(x: cint): cint {.exportc: "nimrecover_exported", cdecl.} = x + 1

when isMainModule:
  let d = Dog(name: "Rex", legs: 4, breedName: "Shiba")
  d.breed = "Akita"
  echo greet(d.name), " ", $Animal(d), " ", d.speak(), " ", d[0], " ", d == d, " ", d.breed
  var t = initTable[string, int]()
  t["alpha"] = 1
  t["beta"] = 2
  for k, v in t: echo k, "=", v
  echo "x,y,z".split(','), " ", getCurrentDir().len > 0, " ", $cGreen
  echo helperProc(3), " ", newSquare(2.0).area, " ", fakeHello("pkg")
  let counter = makeCounter()
  echo counter(), counter()
  for i in countTo(3): echo "count ", i
  try:
    failing("bad input")
  except ParseFailure as e:
    echo "caught: ", e.msg
  echo 3 <=> 4, " ", unicodeNamé(21), 字(), " ", exportedProc(41)
  echo "a literal with\ttab and \"quotes\"", " ", "multi\nline"
  echo "embedded\0NUL", " ", "nim-recover fixture marker 7f3a"
