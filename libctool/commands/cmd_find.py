"""libctool: commands / cmd_find."""

from ..core.match import auto_find_libc
from ..core.report import set_data
from ..ui.args import (
    ensure_pwntools_loaded,
    require_existing_elf,
    validate_candidate_limit,
)


def run_find_command(args, parser):
    ensure_pwntools_loaded()
    validate_candidate_limit(args, parser)
    target_elf = require_existing_elf(args.elf, '目标 ELF ')
    matches = auto_find_libc(
        target_elf,
        candidate_limit=args.candidate_limit,
        group_variants=not args.all_variants,
    )
    set_data(
        matches=matches,
        totalMatches=len(matches),
        shownMatches=len(matches),
        selection={'candidateLimit': args.candidate_limit, 'allVariants': not not args.all_variants},
    )
