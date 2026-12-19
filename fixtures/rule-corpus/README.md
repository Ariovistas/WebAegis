# Rule accuracy corpus (experiment E03)

Hand-labeled lines for the frozen static rules. A line that a rule must report ends with
`expect: RULE-ID` in a comment. Every other line must stay quiet, including the
`*_benign.*` files, which hold the corrected version of each pattern. `webaegis evaluate`
reports true positives, false positives and false negatives per rule. Nothing here runs.
