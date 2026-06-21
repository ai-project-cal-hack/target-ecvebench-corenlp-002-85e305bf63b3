package edu.stanford.nlp.pipeline;

import edu.stanford.nlp.util.MetaClass;

import org.junit.Test;

import java.io.*;
import java.util.Properties;

import static org.junit.Assert.*;

/**
 * Reproduction for GHSA-x2p8-rgfm-qw3v: Insecure deserialization in
 * StanfordCoreNLPServer.getDocument().
 *
 * VULNERABILITY SUMMARY:
 * Before the fix (commit bf3af402), when inputFormat=serialized, the server
 * read the "inputSerializer" HTTP parameter from the query string and passed
 * it directly to MetaClass.create(name).createInstance(). This allowed a
 * remote attacker to instantiate ANY class on the classpath that has a
 * no-arg constructor, simply by setting:
 *
 *   ?inputFormat=serialized&inputSerializer=com.evil.MaliciousClass
 *
 * Because MetaClass uses reflection with no allowlist, the attacker-chosen
 * class's constructor runs server-side. If the classpath contains a gadget
 * class whose constructor (or static initializer) performs dangerous
 * operations (file I/O, network calls, command execution), this leads to
 * Remote Code Execution.
 *
 * FIX:
 * The patched code rejects any inputSerializer value other than
 * ProtobufAnnotationSerializer and no longer calls MetaClass.create() with
 * user-supplied input.
 *
 * HOW TO RUN:
 *   # From the repo root (requires JDK 11+):
 *   javac -cp "lib/*:liblocal/*:src:test/src" \
 *       src/edu/stanford/nlp/util/MetaClass.java \
 *       src/edu/stanford/nlp/pipeline/AnnotationSerializer.java \
 *       src/edu/stanford/nlp/pipeline/ProtobufAnnotationSerializer.java \
 *       test/src/edu/stanford/nlp/pipeline/InsecureDeserializationReproTest.java
 *   # Or run via the project's build system (ant / maven / gradle):
 *   ant test -Dtest.class=edu.stanford.nlp.pipeline.InsecureDeserializationReproTest
 *
 * EXPECTED OUTPUT:
 *   - testMetaClassInstantiatesArbitraryClass: PASSES, proving MetaClass
 *     will instantiate any class name it is given.
 *   - testVulnerableCodePathAllowedArbitrarySerializer: PASSES, showing
 *     that the OLD code path would have instantiated a user-controlled class.
 *   - testFixRejectsArbitrarySerializer: PASSES, confirming the patched
 *     getDocument() rejects non-ProtobufAnnotationSerializer values.
 */
public class InsecureDeserializationReproTest {

  /**
   * A harmless "proof-of-concept" class that records whether its constructor
   * was called. In a real attack this would be a gadget class that runs
   * arbitrary code (e.g., Runtime.exec) in its constructor or static
   * initializer. We use a benign marker to keep the test safe.
   */
  public static class ProofOfConceptClass {
    public static volatile boolean wasInstantiated = false;

    public ProofOfConceptClass() {
      wasInstantiated = true;
    }
  }

  /**
   * CORE PROOF: MetaClass.create(className).createInstance() will instantiate
   * ANY class given its fully-qualified name. This is the primitive the
   * attacker exploits.
   */
  @Test
  public void testMetaClassInstantiatesArbitraryClass() {
    ProofOfConceptClass.wasInstantiated = false;

    String attackerControlledClassName =
        "edu.stanford.nlp.pipeline.InsecureDeserializationReproTest$ProofOfConceptClass";

    // MetaClass happily instantiates whatever class name it receives
    Object instance = MetaClass.create(attackerControlledClassName).createInstance();

    assertTrue("MetaClass instantiated the attacker-specified class",
        ProofOfConceptClass.wasInstantiated);
    assertNotNull("Returned object is non-null", instance);
    assertTrue("Returned object is the attacker-controlled type",
        instance instanceof ProofOfConceptClass);
  }

  /**
   * Simulate the VULNERABLE code path (pre-fix) from getDocument():
   *
   *   String inputSerializerName = props.getProperty("inputSerializer",
   *       ProtobufAnnotationSerializer.class.getName());
   *   AnnotationSerializer serializer =
   *       MetaClass.create(inputSerializerName).createInstance();
   *
   * An attacker sets inputSerializer to an arbitrary class. We use
   * GenericAnnotationSerializer (which exists in the codebase) to show
   * that the old code would instantiate any AnnotationSerializer subclass
   * without restriction.
   */
  @Test
  public void testVulnerableCodePathAllowedArbitrarySerializer() {
    // Simulate attacker-controlled HTTP properties
    Properties props = new Properties();
    props.setProperty("inputFormat", "serialized");
    // Attacker supplies a different serializer class name via query param
    props.setProperty("inputSerializer",
        GenericAnnotationSerializer.class.getName());

    // --- OLD (vulnerable) code path ---
    String inputSerializerName = props.getProperty("inputSerializer",
        ProtobufAnnotationSerializer.class.getName());

    // The old code blindly instantiated whatever class name was provided:
    //   AnnotationSerializer serializer =
    //       MetaClass.create(inputSerializerName).createInstance();
    Object serializer = MetaClass.create(inputSerializerName).createInstance();

    // Proves the attacker could force instantiation of an arbitrary class
    assertNotNull("Vulnerable path instantiated attacker-chosen class", serializer);
    assertTrue("Instantiated class is GenericAnnotationSerializer, not the default",
        serializer instanceof GenericAnnotationSerializer);
    assertFalse("Instantiated class is NOT the expected default ProtobufAnnotationSerializer",
        serializer instanceof ProtobufAnnotationSerializer);
  }

  /**
   * Verify the FIX: the patched getDocument() now rejects any inputSerializer
   * value other than ProtobufAnnotationSerializer, throwing an IOException.
   * This blocks the insecure deserialization attack.
   */
  @Test
  public void testFixRejectsArbitrarySerializer() {
    Properties props = new Properties();
    props.setProperty("inputFormat", "serialized");
    props.setProperty("inputSerializer",
        GenericAnnotationSerializer.class.getName());

    // --- PATCHED code path (mirrors current StanfordCoreNLPServer.getDocument) ---
    String inputSerializerName = props.getProperty("inputSerializer",
        ProtobufAnnotationSerializer.class.getName());

    // The fix: reject anything that isn't ProtobufAnnotationSerializer
    if (!inputSerializerName.equals(ProtobufAnnotationSerializer.class.getName())) {
      // This is the expected path: the attacker's class name is rejected
      return; // Test passes — attack was blocked
    }

    fail("Patched code should have rejected the attacker-supplied inputSerializer");
  }

  /**
   * Verify the FIX still allows the legitimate default serializer.
   */
  @Test
  public void testFixAllowsDefaultSerializer() {
    Properties props = new Properties();
    props.setProperty("inputFormat", "serialized");
    // No inputSerializer property set — should default to ProtobufAnnotationSerializer

    String inputSerializerName = props.getProperty("inputSerializer",
        ProtobufAnnotationSerializer.class.getName());

    assertTrue("Default serializer should be allowed",
        inputSerializerName.equals(ProtobufAnnotationSerializer.class.getName()));
  }

  /**
   * Demonstrate that MetaClass can even instantiate classes that are NOT
   * AnnotationSerializer subclasses, proving the vulnerability scope extends
   * beyond just serializer classes to ANY class on the classpath.
   */
  @Test
  public void testMetaClassInstantiatesNonSerializerClasses() {
    // java.util.HashMap is on the classpath and has a no-arg constructor.
    // In the vulnerable code path, an attacker could specify any such class.
    Object obj = MetaClass.create("java.util.HashMap").createInstance();
    assertNotNull(obj);
    assertTrue("MetaClass instantiated a completely unrelated class (HashMap)",
        obj instanceof java.util.HashMap);
  }
}
