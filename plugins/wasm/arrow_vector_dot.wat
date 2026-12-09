;; Zero-copy Apache Arrow vector dot-product and transform plugin
(module
  (import "hgb_arrow" "read_f32" (func $read_f32 (param i32 i32) (result f32)))
  (import "hgb_arrow" "write_f32" (func $write_f32 (param i32 i32 f32) (result i32)))
  (memory (export "memory") 1)

  (func (export "arrow_dot") (param $dim i32) (result f32)
    (local $i i32)
    (local $acc f32)
    (local.set $i (i32.const 0))
    (local.set $acc (f32.const 0.0))
    (block $break
      (loop $loop
        (br_if $break (i32.ge_s (local.get $i) (local.get $dim)))
        (local.set $acc
          (f32.add
            (local.get $acc)
            (f32.mul
              (call $read_f32 (i32.const 0) (local.get $i))
              (call $read_f32 (i32.const 1) (local.get $i))
            )
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (local.get $acc)
  )

  (func (export "arrow_scale_into") (param $dim i32) (param $alpha f32) (result f32)
    (local $i i32)
    (local $val f32)
    (local $sum f32)
    (local.set $i (i32.const 0))
    (local.set $sum (f32.const 0.0))
    (block $break
      (loop $loop
        (br_if $break (i32.ge_s (local.get $i) (local.get $dim)))
        (local.set $val
          (f32.mul (call $read_f32 (i32.const 0) (local.get $i)) (local.get $alpha))
        )
        (drop (call $write_f32 (i32.const 2) (local.get $i) (local.get $val)))
        (local.set $sum (f32.add (local.get $sum) (local.get $val)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (local.get $sum)
  )
)
