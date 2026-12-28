// Native Rust equivalent; previous proof does not apply to this executable.
// Four masks supplied by the value-comparing planner. 0=refuse, 1=keep,
// 2=write target, 3=delete the tracked path. A dirty path never mutates.
pub fn action(staged: usize, dirty: usize, differs: usize, present: usize) -> usize
{
    if staged != 0 || dirty != 0 { 0 }
    else if differs == 0 { 1 }
    else if present == 0 { 3 }
    else { 2 }
}
