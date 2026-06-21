#!/usr/bin/env bash
# ============================================================================
# Reproduction script for GHSA-x2p8-rgfm-qw3v
# Insecure deserialization in StanfordCoreNLPServer.getDocument()
# ============================================================================
#
# VULNERABILITY:
#   In the getDocument() method of StanfordCoreNLPServer.java, when
#   inputFormat=serialized, the "inputSerializer" HTTP query parameter was
#   passed directly to MetaClass.create(name).createInstance(), allowing
#   remote attackers to instantiate ANY class on the classpath via:
#
#     POST /?inputFormat=serialized&inputSerializer=com.evil.MaliciousClass
#
#   If the classpath contains a gadget class whose constructor or static
#   initializer performs dangerous operations (command execution, file I/O,
#   network calls), this leads to Remote Code Execution (RCE).
#
# FIX (commit bf3af402):
#   The patched code rejects any inputSerializer value other than
#   ProtobufAnnotationSerializer and uses "new ProtobufAnnotationSerializer()"
#   instead of MetaClass.create(userInput).createInstance().
#
# USAGE:
#   ./repro_GHSA-x2p8-rgfm-qw3v.sh
#
# REQUIREMENTS:
#   JDK 11+ (tested with JDK 17)
# ============================================================================

set -euo pipefail
cd "$(dirname "$0")"

echo "=== GHSA-x2p8-rgfm-qw3v Reproduction ==="
echo ""
echo "Step 1: Compiling source classes..."
mkdir -p build/classes
javac -cp "lib/*" \
    -d build/classes \
    -sourcepath src \
    src/edu/stanford/nlp/util/MetaClass.java \
    src/edu/stanford/nlp/pipeline/AnnotationSerializer.java \
    src/edu/stanford/nlp/pipeline/ProtobufAnnotationSerializer.java \
    src/edu/stanford/nlp/pipeline/GenericAnnotationSerializer.java \
    2>&1 | grep -v "^Note:" || true

echo "Step 2: Compiling reproduction test..."
javac -cp "lib/*:liblocal/*:build/classes" \
    -d build/classes \
    test/src/edu/stanford/nlp/pipeline/InsecureDeserializationReproTest.java

echo "Step 3: Running reproduction tests..."
echo ""
java -cp "lib/*:liblocal/*:build/classes" \
    org.junit.runner.JUnitCore \
    edu.stanford.nlp.pipeline.InsecureDeserializationReproTest

echo ""
echo "=== All tests passed ==="
echo ""
echo "EVIDENCE:"
echo "  - testMetaClassInstantiatesArbitraryClass: MetaClass.create(name).createInstance()"
echo "    instantiates ANY class from a user-supplied string (the attack primitive)."
echo "  - testVulnerableCodePathAllowedArbitrarySerializer: The OLD getDocument() code"
echo "    used MetaClass to instantiate an attacker-chosen serializer class."
echo "  - testFixRejectsArbitrarySerializer: The PATCHED code rejects non-default"
echo "    inputSerializer values, blocking the attack."
echo "  - testFixAllowsDefaultSerializer: The fix still allows the legitimate default."
echo "  - testMetaClassInstantiatesNonSerializerClasses: MetaClass can even instantiate"
echo "    classes that are NOT AnnotationSerializer subclasses (e.g., java.util.HashMap),"
echo "    showing the attack surface extends to ANY class on the classpath."
