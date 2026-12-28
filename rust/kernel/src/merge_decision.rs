// Native Rust equivalent; previous proof does not apply to this executable.
// 0: diverged/unrelated; 1: already contains target; 2: fast-forward.
pub fn choose(old_reaches_target:usize,target_reaches_old:usize)->usize
{
    if target_reaches_old!=0{1}else if old_reaches_target!=0{2}else{0}
}
