# Sample behind the provenance figure

`sampled_binaries.csv` lists the 993 ELF files of an Ubuntu 22.04 server that the provenance figure of the paper is
computed from (1,000 files were sampled at random from `/usr/bin`, `/usr/sbin`, `/usr/lib` and `/usr/libexec`; the source
package of seven could not be unpacked).

Columns:

- `binary_path`: path of the sampled file.
- `source_pkg`: source package of the binary package that owns the file (`dpkg -S`, then the package's source field).
- `binname`: name of the binary, used for the name form.
- `p_src`, `n_src`, `v_src`: whether the source package holds a path with a source-file extension, the binary's name, and a
  word followed by a version number (1 = present).
- `p_bin`, `n_bin`, `v_bin`: the same three forms in the strings of the binary.
