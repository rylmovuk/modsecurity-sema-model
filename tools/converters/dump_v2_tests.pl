#!/usr/bin/perl
# Evaluate ModSecurity v2 regression test files (tests/regression/**/*.t) the
# way run-regression-tests.pl does, with stubbed helpers, and print them as
# JSON. Meant to run in a throwaway container with no network:
#
#   docker run --rm --network none -v <regression>:/in:ro -v <this dir>:/tools:ro \
#       perl:5.40-slim perl /tools/dump_v2_tests.pl /in > v2-tests.json
#
# Regexps (qr//) become {"regex": "(?^i:...)"}; code refs that are not
# evaluated become {"code": true}.
use strict;
use warnings;
use JSON::PP;
use File::Find;

# Same environment as run-regression-tests.pl, with placeholders for paths
# that the converter rewrites or strips.
%ENV = (%ENV,
    SERVER_NAME => "localhost", SERVER_PORT => "8088",  # runner default
    SERVER_ROOT => "\@SERVER_ROOT\@", TEST_SERVER_ROOT => "\@TEST_SERVER_ROOT\@",
    DATA_DIR => "\@DATA_DIR\@", TEMP_DIR => "\@TEMP_DIR\@", UPLOAD_DIR => "\@UPLOAD_DIR\@",
    CONF_DIR => "\@CONF_DIR\@", MODULES_DIR => "\@MODULES_DIR\@", LOGS_DIR => "\@LOGS_DIR\@",
    SCRIPT_DIR => "\@SCRIPT_DIR\@", REGRESSION_DIR => "\@REGRESSION_DIR\@",
    DIST_ROOT => "\@DIST_ROOT\@", AUDIT_LOG => "\@AUDIT_LOG\@", DEBUG_LOG => "\@DEBUG_LOG\@",
    ERROR_LOG => "\@ERROR_LOG\@", HTTPD_CONF => "\@HTTPD_CONF\@", HTDOCS => "\@HTDOCS\@",
    USER_AGENT => "ModSecurity Regression Tests/1.2.3", RUNASUSER => "\@RUNASUSER\@",
);

package HTTP::Request;
sub new {
    my ($class, $method, $url, $headers, $content) = @_;
    return bless { method => $method, url => $url,
                   headers => [ @{ $headers || [] } ], content => $content }, $class;
}
package main;

# Copied from run-regression-tests.pl.in
sub normalize_raw_request_data {
    my $r = $_[0];
    $r =~ s/^[ \t]*\x0d?\x0a//s;
    my($indention) = ($r =~ m/^([ \t]*)/s);
    $r =~ s/^$indention//mg;
    $r =~ s/(\x0d?\x0a)[ \t]+$/$1/s;
    $r =~ s/^\x0a/\x0d\x0a/mg;
    $r =~ s/([^\x0d])\x0a/$1\x0d\x0a/mg;
    return $r;
}
sub match_file { return undef }
# Copied from run-regression-tests.pl.in
sub encode_chunked {
    my($data, $size) = @_;
    $size = 128 unless ($size);
    my $chunked = "";
    my $n = 0;
    my $bytes = length($data);
    while ($bytes >= $size) {
        $chunked .= sprintf "%x\x0d\x0a%s\x0d\x0a", $size, substr($data, $n, $size);
        $n += $size;
        $bytes -= $size;
    }
    if ($bytes) {
        $chunked .= sprintf "%x\x0d\x0a%s\x0d\x0a", $bytes, substr($data, $n, $bytes);
    }
    $chunked .= "0\x0d\x0a\x0d\x0a"
}

sub plain {
    my ($v, $eval_code) = @_;
    my $r = ref $v;
    return $v if $r eq "";
    return { regex => "$v" } if $r eq "Regexp";
    if ($r eq "CODE") {
        return { code => JSON::PP::true } unless $eval_code;
        my $out = eval { $v->() };
        return defined $out ? plain($out, 0) : { code => JSON::PP::true, error => "$@" };
    }
    return [ map { plain($_, $eval_code) } @$v ] if $r eq "ARRAY";
    if ($r eq "HTTP::Request") {
        return { http_request => { method => $v->{method}, url => $v->{url},
                 headers => $v->{headers}, content => $v->{content} } };
    }
    return { map { $_ => plain($v->{$_}, $eval_code && $_ ne "test" && $_ ne "prerun") } keys %$v }
        if $r eq "HASH";
    return { unknown_ref => $r };
}

my $root = shift or die "usage: $0 REGRESSION_DIR\n";
my @files;
find(sub { push @files, $File::Find::name if /\.t$/ }, $root);
my @out;
for my $fn (sort @files) {
    open(my $fh, "<", $fn) or die "$fn: $!";
    my $data = do { local $/; <$fh> };
    my @C;
    eval "\@C = ($data)";
    (my $rel = $fn) =~ s/^\Q$root\E\/?//;
    if ($@) { push @out, { file => $rel, error => "$@" }; next; }
    my $n = 0;
    for my $t (@C) {
        $n++;
        push @out, { file => $rel, n => $n, test => plain($t, 1) };
    }
}
print JSON::PP->new->canonical->pretty->encode(\@out);
