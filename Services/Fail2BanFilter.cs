using System.Text.RegularExpressions;

namespace Jailer.Services
{
    /// <summary>
    /// Translates fail2ban filter syntax into a .NET regular expression.
    ///
    /// Supported constructs (mirroring fail2ban's default definitions):
    ///   &lt;HOST&gt;             -> an IPv4 address pattern (same octet logic as the IP extractor)
    ///   %(__prefix_line)s   -> "month day time" plus any host/tag tokens that follow, e.g.
    ///                          "Jan 15 10:23:45 myhost sshd[123]: " (the lazy token run stops as
    ///                          soon as the rest of the filter can match)
    ///   %(varname)s         -> .*?                    (any other fail2ban variable becomes a wildcard)
    ///
    /// Multi-line filters follow fail2ban semantics: each line is an independent alternative,
    /// so the lines are joined with '|' into one big alternation. Lines are only split when the
    /// square/parenthesis brackets are balanced, which keeps constructs such as "[iI\n]" (a
    /// character class spanning two physical lines) intact.
    /// </summary>
    public static class Fail2BanFilter
    {
        private const string IPv4Pattern = @"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)";
        private const string IPv6Pattern = @"(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}|(?:[a-fA-F0-9]{1,4}(?::[a-fA-F0-9]{1,4}){0,6}::(?:[a-fA-F0-9]{1,4}(?::[a-fA-F0-9]{1,4}){0,6})?|::(?:[a-fA-F0-9]{1,4}(?::[a-fA-F0-9]{1,4}){0,7}))";
        private const string HostPattern = $@"({IPv4Pattern}|{IPv6Pattern})";

        // Matches "month day time", then a lazy run of host/tag tokens (each with its trailing
        // whitespace or end-of-line) before the message, so filters may start mid-token.
        private const string PrefixLinePattern =
            @"(?:\S+\s+\d{1,2}\s+\d{1,2}:\d{2}:\d{2}\s+)(?:\S+:?(?:\s+|$))*?";

        // The optional trailing whitespace is captured so TranslateLine can decide whether the
        // separator after a %(__prefix_line)s must stay literal or become optional.
        private static readonly Regex VariableRegex = new(@"%\((?<name>[A-Za-z_][A-Za-z0-9_]*)\)s(?<sep>\s+)?", RegexOptions.Compiled);
        private static readonly Regex HostPlaceholderRegex = new(@"<HOST>", RegexOptions.Compiled);

        /// <summary>Translates a fail2ban-style filter into an equivalent .NET regex pattern.</summary>
        public static string Translate(string filter)
        {
            if (string.IsNullOrWhiteSpace(filter))
            {
                return string.Empty;
            }

            var lines = SplitAlternatives(filter);
            var translated = lines.Select(TranslateLine).Where(l => l.Length > 0).ToList();
            return string.Join("|", translated);
        }

        /// <summary>Compiles a fail2ban-style filter for matching. Throws on invalid patterns.</summary>
        public static Regex Compile(string filter) => new(Translate(filter), RegexOptions.Multiline | RegexOptions.Compiled);

        private static string TranslateLine(string line)
        {
            var translated = VariableRegex.Replace(line, match =>
            {
                var name = match.Groups["name"].Value;
                var sep = match.Groups["sep"];

                if (name != "__prefix_line")
                {
                    // Unknown fail2ban variable: wildcard, keeping any separator whitespace.
                    return ".*?" + (sep.Success ? sep.Value : string.Empty);
                }

                // The prefix may stop mid-token (see PrefixLinePattern), so when the filter put a
                // space after it that separator becomes optional instead of literal.
                return PrefixLinePattern + (sep.Success ? @"\s*" : string.Empty);
            });

            return HostPlaceholderRegex.Replace(translated, HostPattern);
        }

        /// <summary>
        /// Splits a filter into its per-line alternatives. A newline only starts a new
        /// alternative when the brackets seen so far are balanced; otherwise it is part of
        /// the current line (e.g. inside a character class).
        /// </summary>
        private static IEnumerable<string> SplitAlternatives(string filter)
        {
            var current = new System.Text.StringBuilder();
            var depth = 0;
            var escaped = false;

            foreach (var ch in filter)
            {
                if (ch == '\r')
                {
                    continue; // normalize CRLF to LF before deciding on a split
                }

                if (ch == '\n')
                {
                    if (depth <= 0)
                    {
                        yield return current.ToString().Trim();
                        current.Clear();
                    }
                    else
                    {
                        current.Append(ch); // keep the newline inside the open bracket expression
                    }

                    escaped = false;
                    continue;
                }

                if (escaped)
                {
                    current.Append(ch);
                    escaped = false;
                    continue;
                }

                if (ch == '\\')
                {
                    current.Append(ch);
                    escaped = true;
                    continue;
                }

                switch (ch)
                {
                    case '[': depth++; break;
                    case ']': if (depth > 0) depth--; break;
                }

                current.Append(ch);
            }

            yield return current.ToString().Trim();
        }
    }
}
