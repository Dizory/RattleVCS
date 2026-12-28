// Native Rust equivalent; previous proof does not apply to this executable.
// When both branches modified a path differently, do not pick a side.
pub fn choose(same:usize,ours_base:usize,theirs_base:usize)->usize
{
    if same!=0{1}else if ours_base!=0{2}else if theirs_base!=0{1}else{0}
}
