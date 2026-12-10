type
  Widget* = ref object of RootObj
    id*: int

proc helperProc*(x: int): string =
  let w = Widget(id: x)
  "helper-" & $x & "-" & $w.id
