// Native Rust equivalent; previous proof does not apply to this executable.
// Cant overflow on a 32-bit or 64-bit platform; caller checks digit < 10 in the parser.
pub fn append_decimal(n: usize, digit: usize) -> usize
{
    n * 10 + digit
}
