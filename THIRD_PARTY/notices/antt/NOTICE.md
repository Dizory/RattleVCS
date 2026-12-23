# Third-party notices

This page lists work by others that AnTT's folder ports, transcribes, follows or links, and where each license text is kept.
A file that is ported or copied lies under `third_party/PROJECT/`, with upstream's header where it has one, and a link stands at its place in the tree. Some files of ours lie among them, in `third_party/cubical` and `third_party/mathlib`, since they belong to those ports; they have our header. The table names the main places, not every file that cites an upstream.
Each license file under `third_party/` is kept as we received it: do not edit it. The files named `COPYRIGHT`, but for Isabelle's and Rust's, gather the copyright and author lines of the upstream files that are ported or cited.

| upstream | license | version | where in AnTT | file |
|---|---|---|---|---|
| Agda's cubical library | MIT; one file, `Cubical/Tactics/Reflection.agda`, is BSD-3-Clause and is not ported | 0.9 | `third_party/cubical` (`src`, translated by `tools/agda2antt`, is `port/cubical`); statements of `lib/src`, `bench` and the fixtures | `third_party/cubical/LICENSE` |
| Agda's built-in modules | MIT | 2.8.0 | `third_party/agda`, `third_party/cubical/src/Agda`; the helpers for `%` and `/` in `lib/src` | `third_party/agda/LICENSE` |
| mathlib | Apache-2.0 | 51e6992e | `third_party/mathlib`, for `port/collections`, two files of `port/seplogic` and files of `lib/src`: statements transcribed | `third_party/mathlib/LICENSE`, `COPYRIGHT` |
| Lean core | Apache-2.0 | 4.33.0-rc2 | `third_party/lean4`, for `lib` and the fixtures: statements transcribed | `third_party/lean4/LICENSE`, `COPYRIGHT` |
| Batteries | Apache-2.0 | 76e1c118, which mathlib 51e6992e pins | `third_party/batteries`, and `lib/src/List.antt`: statements transcribed | `third_party/batteries/LICENSE`, `COPYRIGHT` |
| iris-lean | Apache-2.0, with a NOTICE | c2485783 (the port's own headers say a09be69) | `third_party/iris-lean`, for the files of `port/seplogic/src/Bi` and `ProofMode` that restate it, by way of the port below | `third_party/iris-lean/LICENSE`, `NOTICE`, `COPYRIGHT` |
| Iris | BSD-3-Clause | b3495ef9 has the license | `third_party/iris`, for four files of `port/seplogic` (names, statements and steps of proofs, by way of the port below); names and single laws in other files there | `third_party/iris/LICENSE`, `LICENSE-CODE` |
| std++ | BSD-3-Clause | d510b616 has the license | `third_party/stdpp`, for `port/seplogic/src/Util/Namespace.antt`, by the same way | `third_party/stdpp/LICENSE` |
| a separation logic in Lean, not published | Anthropic's, released here under Apache-2.0, but for the three rows above and two files of mathlib's | | `port/seplogic`, module for module | none |
| crates of Rattle, not published | Anthropic's, released here under Apache-2.0 | | ℚ, the solvers and parts of the analysis in `lib` | none |
| cctt | MIT | ba16f375 | the evaluator of an older kernel, a port that is not published; the files that cite cctt, and those named below; `third_party/cctt/bench` | `third_party/cctt/LICENSE.txt` |
| smalltt | MIT | ea99b0f4 | the unfolding scheme of conversion, in the files named below; programs of `bench/cross` and of tests, in `third_party/smalltt` | `third_party/smalltt/LICENSE.txt` |
| redtt | Apache-2.0, with a NOTICE | ae766588 | proofs in `third_party/redtt` and `port/cubical`; rules of the kernel that cite redtt | `third_party/redtt/LICENSE`, `third_party/redtt/NOTICE` |
| cooltt | Apache-2.0 | b39bf299 | the design of typed conversion, of cofibrations, composite types, unfolding and tactics, in the files of `crates/antt-terms` and `crates/antt-elab` that cite cooltt, and in those named below; the proof of `path_j_refl` in `lib/src` | `third_party/cooltt/LICENSE` |
| elaboration-zoo | BSD-3-Clause | 9626d6c7 | the rules of unification in `crates/antt-refiner/src/unify`; the form of levels in `crates/antt-terms/src/level.rs` | `third_party/elaboration-zoo/LICENSE` |
| kado | Apache-2.0 with LLVM's exceptions | f8905efb | the test of entailment in `crates/antt-terms/src/interval.rs` | `third_party/kado/LICENSE` |
| Unicode Character Database | Unicode License v3 | 15.1.0 | `third_party/unicode/invisible_table.rs`, and the ranges in `invisible_characters.py` (`third_party/unicode/tools/invisible-characters`) | `third_party/unicode/LICENSE-UNICODE` |

`kernels/judge` was written from AnTT's own pages and code (the rule pages, a reference checker that is not published, `crates/antt-native`). Through those pages it follows cctt's and redtt's forms of the Kan rules (`kan.rs`, `cube.rs`, `data.rs`), cooltt's design of typed conversion, cofibrations, composite types and unfolding (`conv.rs`, `cof.rs`, `cube.rs`, `held.rs`), smalltt's unfolding scheme (`conv.rs`, `eval.rs`, `force.rs`) and elaboration-zoo's form of levels (`level.rs`).

`kernels/proved`, four crates, is a port of `kernels/judge`, so it follows the same designs.

`crates/antt-values` is a copy of `kernels/judge` with metavariables, so its files of those names follow the same designs. `crates/antt-refiner` was written from AnTT's specification (`docs/elaborator`). Through those pages it follows elaboration-zoo's rules of unification (`unify/`) and cooltt's design of cofibrations and unfolding (`cube.rs`, `face.rs`, `seal.rs`).

## Files with a part that follows upstream's code

Each file below has a part that follows a program or a proof of the project that is named. The file is kept whole under that project's license, in `third_party/PROJECT/` at its own path, though the part may be one short function or proof; it is built through a link at the path that is named. A file that follows two projects lies under the first.

| project | license; holder | folder | files |
|---|---|---|---|
| redtt | Apache-2.0, with a NOTICE; the RedPRL Development Team | `third_party/redtt` | `crates/antt/tests/formers/Opens.antt` |
| cctt | MIT; András Kovács | `third_party/cctt` | `crates/antt-terms/src/interval.rs` |
| Agda's cubical library | MIT; its contributors | `third_party/cubical` | `crates/antt-core/built-in/prim.core.antt`, `crates/antt-elab/prelude/Derive.antt`, `fixtures/accept/hits/SetTruncElimIntoSets.core.antt`, `lib/reals-classical/src/Classical.antt`, `lib/src/M/Indexed/Lambek.antt`, `lib/src/Quot/FinMap.antt`, `lib/src/Quot/Int.antt` |
| Agda | MIT; its authors | `third_party/agda` | `crates/antt-core/built-in/nat.core.antt`, `crates/antt-elab/src/scope/blocks.rs`, `crates/antt-native/modules/Nat.antt`, `tools/agda2antt/src/agda.rs` |
| Lean 4 | Apache-2.0; as each header says | `third_party/lean4` | `crates/antt/tests/small_texts/grind_found.txt`, `lib/solver/src/NatOrder.antt`, `lib/solver/src/NormNum/Root.antt` |
| mathlib | Apache-2.0; as each header says | `third_party/mathlib` | `lib/solver/src/NormNum/Prime.antt`, `lib/solver/src/Poly.antt` |
| XZ Utils, as in liblzma-sys 0.4.9 (after Crypto++ 5.5.1) | 0BSD; by Wei Dai and Lasse Collin | `third_party/xz` | `crates/antt-bytes/src/hash.rs` |
| sha2 0.11.0 | MIT or Apache-2.0; the RustCrypto Project Developers, Artyom Pavlov | `third_party/sha2` | `crates/antt-appendvec/src/sha_ni.rs` |
| rust-analyzer (lsp-server 0.10.0) | MIT or Apache-2.0; none is named | `third_party/lsp-server` | `crates/antt-lsp/src/framing.rs` |
| Rust (rustc, 76af58f6) | MIT or Apache-2.0; the Rust Project Contributors | `third_party/rust` | `crates/antt-elab/src/nearest.rs` |
| gcd 2.3.0, and num-integer 0.1.47 (`third_party/num-integer`) | MIT or Apache-2.0; Corey Farwell; the Rust Project Developers | `third_party/gcd` | `crates/antt-tactics/src/int.rs` |
| pytudes (`lis.py`) | MIT, by its README; Peter Norvig | `third_party/pytudes` | `crates/antt-terms/src/sexp.rs` |

Also: `Derive.antt` and its print have proofs of redtt's library, and the same terms stand in cctt's tests; `SetTruncElimIntoSets.core.antt` has a term of cctt's; `grind_found.txt` has some proofs of redtt's; `nearest.rs`, `Nat.antt` and its print follow files of Lean 4 too, and carry their headers, whose license file is `third_party/lean4/LICENSE`.

## Other works

The crates that `Cargo.lock` takes from outside state these licenses in their manifests: MIT (`libmimalloc-sys`, `mimalloc`, `zmij`); Unlicense or MIT (`memchr`); MIT or Apache-2.0, with the Unicode License v3 (`unicode-ident`); MIT or Apache-2.0 (all others).

Beside the papers in `docs/sources.md`, AnTT follows or cites these works. A license file that is named here lies under `third_party/`.

| work | license | what follows or cites it |
|---|---|---|
| the HoTT book | CC BY-SA 3.0 | `lib/reals` follows its chapter 11, the integers of `lib/native` its §6.10, and files of `lib/src` cite it; a proof that we port from redtt names an issue of its repository as its source |
| GMP 6.3.0 | LGPL-3.0-or-later or GPL-2.0-or-later | the sizes in `crates/antt-native/tests/nat_second_oracle` were chosen with its methods in view |
| xxHash's specification | its library is BSD-2-Clause (`xxhash/LICENSE`) | `crates/antt-bytes/src/checksum.rs` |
| cubicaltt, yacctt, RedPRL | MIT (`cubicaltt/LICENSE`, `yacctt/LICENSE`, `redprl/LICENSE`) | the form of proofs in `lib/src`, in part by way of redtt |
| Agda's standard library 2.3 | MIT (`agda-stdlib/LICENCE`) | the plan of two proofs on `%` and `/` |
| the Rocq artifact of Gratzer, Møller and Birkedal's paper, a fork of Iris | BSD-3-Clause, by those who used it; its file was not at hand | two statements in `port/seplogic/src/Bi/Persistently/AtRa.antt`, and the precedences of the logic's operators |
| VST | BSD-2-Clause, for the folder that we follow (`vst/LICENSE`) | the tree shares of `port/seplogic`, after Dockins, Hobor and Appel |
| the 1Lab | AGPL-3.0 | the idea and the name of the tactic `hlevel` |
| Aesop | Apache-2.0 (`aesop/LICENSE`) | the idea of the forward rules of `search` |
| Lean 4's tactics | Apache-2.0 (`lean4/LICENSE`) | `grind` follows the published account of its `grind` |
| Isabelle's simplifier | BSD-3-Clause (`isabelle/COPYRIGHT`) | the design of `simp` |
| rustc-hash | Apache-2.0 or MIT (`rustc-hash/`) | the shape of a one-line mix in hash tables |
| Martín Escardó's notes on univalent foundations (arXiv 1911.00580) | arXiv's license to distribute; other terms were not at hand | the notion of structure in `lib/src/Sip.antt`, and a lemma of `Equiv.antt` |
| Intel's paper "Intel SHA Extensions" (Gulley and others, 2013); FIPS 180-4 | papers, cited | `crates/antt-appendvec/src/sha_ni.rs`, `crates/antt-bytes/src/hash.rs` |

Pages and fixtures quote short passages and examples of the papers, with their source.
Hash tables, and generators of test data, in several crates multiply by constants that are known from MurmurHash3, SplitMix64, wyhash, FNV, PCG and rustc-hash. Some also have the shape of rustc-hash's one-line mix (rotate, xor, multiply). `crates/antt-text/src/pool.rs` and some tests use Marsaglia's xorshift, and some tests the constant of Vigna's xorshift64*.

## Where each file comes from

Each file is taken from the source in the last column.

| file under `third_party/` | sha256 | source |
|---|---|---|
| `agda/LICENSE` | `a07da943d7a2a735b2c9ad6cd3a7bdb8d4908e4160d43787c7365f871e30b7d9` | `agda-v2.8.0-3d04bacca8-tree-gitarchive.tar.gz` (sha256 `04240aa257c1b2a7093e02be6e2d6772c334d5dfa4988a16a535037b14f41246`), the archive of Agda's tree |
| `batteries/LICENSE` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | the archive of Batteries 76e1c118 |
| `cubical/LICENSE` | `c3fbd54b18ff05791cd4b9fa0b731f07580015806b22926d9b85816862e6690e` | the repository of the cubical library, at c2d05f7909c2 |
| `cctt/LICENSE.txt` | `6d1af462b683165c1b10ed36a0d3c1e1b09f50924b30f16d85918402523210f9` | `cctt-main.zip` |
| `cooltt/LICENSE` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | `cooltt-main.zip` |
| `elaboration-zoo/LICENSE` | `a6a9022913ec9863b3f2619eca5d9ebfffd984624ee9d480de108de8d0633eff` | `elaboration-zoo-master.zip` |
| `iris-lean/LICENSE` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | the copy that the Lean separation logic keeps |
| `iris-lean/NOTICE` | `462bfc54aa9ee453c380763e5c6260b49d0e5011f9da53eb5d9d780bc74196b0` | the repository of iris-lean, at 740e2c4a9c67 |
| `kado/LICENSE` | `3b26cd02b9d9bf324bce59edd88c02cb93fa9a908528b805264db8cde53295e6` | `kado-main.zip` |
| `lean4/LICENSE` | `8b28515ffffc5c0fe2807d8ae3735b00b324d9b7ce807dd63ff6ac8922fbce7e` | `lean4-master.zip`; release 4.33.1 has the same file (note 1) |
| `mathlib/LICENSE` | `b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1` | the archive of mathlib 51e6992e |
| `redtt/LICENSE` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | `redtt-master.zip` |
| `redtt/NOTICE` | `5438f08d1905d99b76399229f3943f3e17a130009a5cb707cef9da9631c27d48` | the same archive |
| `smalltt/LICENSE.txt` | `5d948ab79016e701b647e5d72db2c98e01a7486eb9c03efefeb5dc97f70435f8` | `smalltt-master.zip` |
| `unicode/LICENSE-UNICODE` | `f7db81051789b729fea528a63ec4c938fdcb93d9d61d97dc8cc2e9df6d47f2a1` | the same file as in the crate unicode-ident 1.0.24 (note 2) |
| `aesop/LICENSE` | `c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4` | the archive of Aesop v4.30.0 |
| `agda-stdlib/LICENCE` | `a50cee7356598d10561b1ced75d33e73e6f7f54d217148cde0cadf4cc6170da0` | the source of the library, 2.3 |
| `iris/LICENSE` | `b8db39b9a49ba7a283437f8b63d35903ad7169f824af10763e9b4cb6ddf70486` | the repository of Iris, at b3495ef9 |
| `iris/LICENSE-CODE` | `33a506f1d35644a275cd3e04045d67e87087ae700a6ccd9e7d468f9525a38f71` | the same |
| `isabelle/COPYRIGHT` | `44176a9195f0d6110302ca58c302437b2d6685049d4b8a7c1117121883d4b64d` | the archive of Isabelle2025-2 |
| `rustc-hash/LICENSE-APACHE` | `95bd3988beee069fa2848f648dab43cc6e0b2add2ad6bcb17360caf749802bcc` | the crate rustc-hash 2.1.3 |
| `rustc-hash/LICENSE-MIT` | `30fefc3a7d6a0041541858293bcbea2dde4caa4c0a5802f996a7f7e8c0085652` | the same |
| `stdpp/LICENSE` | `bc4fe79f9b7f78bc6e4e61e1f7c430b1e413b82de4aacb9355ade5e43bad2a69` | the repository of std++, at d510b616 |
| `vst/LICENSE` | `1681071efc9cb22a656dbbe7130327359b2f2e72ee0bb622ae24ff08522fcaed` | the repository of VST, at f384d2db |
| `xxhash/LICENSE` | `6ffedbc0f7878612d2b23589f1ff2ab15633e1df7963a5d9fc750ec5500c7e7a` | the archive of xxHash 0.8.3 |
| `gcd/LICENSE-APACHE` | `a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2` | the release that is named above |
| `gcd/LICENSE-MIT` | `4c9222d8d8ec233ffc1b317729878430f2db2a49cb2324c856a02e9848a3c185` | the release that is named above |
| `lsp-server/LICENSE-APACHE` | `62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a` | the release that is named above |
| `lsp-server/LICENSE-MIT` | `23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3` | the release that is named above |
| `num-integer/LICENSE-APACHE` | `a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2` | the release that is named above |
| `num-integer/LICENSE-MIT` | `6485b8ed310d3f0340bf1ad1f47645069ce4069dcc6bb46c7d5c6faf41de1fdb` | the release that is named above |
| `pytudes/LICENSE` | `23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3` | the plain text of that license, with no holder: we lack the file of pytudes, and the header is from a stored page |
| `rust/COPYRIGHT` | `172020dbfd5b53a226dfde77616190a48dcff519b0bc0e6deb91a8450782c4af` | the release that is named above |
| `rust/LICENSE-APACHE` | `62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a` | the release that is named above |
| `rust/LICENSE-MIT` | `b71bd43a069ca0641a9ecfe585ca7b3c53b5cc1608f8b68321168698e28b5ea1` | the release that is named above |
| `sha2/LICENSE-APACHE` | `a9040321c3712d8fd0b09cf52b17445de04a23a10165049ae187cd39e5c86be5` | the release that is named above |
| `sha2/LICENSE-MIT` | `831e0f43ad0bf014c1c4fec5767aae470434c1d66d6e671be2d823e729063e25` | the release that is named above |
| `xz/LICENSE-0BSD` | `0b01625d853911cd0e2e088dcfb743261034a091bb379246cb25a14cc4c74bf1` | the release that is named above |
| `cubicaltt/LICENSE` | `f07c5588ecf7e234e307b0954c6882a5f44f99b187042b9e41e43e3089a36a7e` | the repository of cubicaltt |
| `yacctt/LICENSE` | `b2bc15b01370ec158d5c0b53f7cfce9f5d901b4f8b4306040aac2770bb226bb6` | the repository of yacctt |
| `redprl/LICENSE` | `4717e585d7e6b7ca4b6d98b4331fdc9eb9007b583e936aef4cbac76b6543b9d3` | the repository of sml-redprl |

The versions of cctt, cooltt, elaboration-zoo, kado, smalltt and redtt are the commits that their archives' zip comments give.

1. The port follows 4.33.0-rc2. The file is the same in the releases 4.33.1 and 4.35.0.
2. This is the Unicode License v3 as unicode-ident 1.0.24 ships it.

The headers of six files of iris-lean (`BI/BIBase`, `BI`, `Classes`, `Extensions`, `Instances`, `Updates`) are those of a later commit, ec3bd660. The files of Agda's cubical library, Agda, cctt, cooltt, redtt, smalltt, Iris and std++ have no header.
