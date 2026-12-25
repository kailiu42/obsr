# SPDX-License-Identifier: MIT
addhandler obsr_record_recipe_parse
obsr_record_recipe_parse[eventmask] = "bb.event.RecipeParsed"
python obsr_record_recipe_parse() {
    import os
    name = d.getVar("FILE")
    fd = os.open(d.getVar("TOPDIR") + "/recipe-parses", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, (name + "\n").encode())
    finally:
        os.close(fd)
}
