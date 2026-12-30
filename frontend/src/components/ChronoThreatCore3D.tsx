import React, { useMemo, useRef } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import * as THREE from 'three';

interface CoreProps {
  anomalyLevel: number; // 0..1
  scrollProgress: number;
}

const TourbillonCore: React.FC<CoreProps> = ({ anomalyLevel, scrollProgress }) => {
  const groupRef = useRef<THREE.Group>(null);
  const outerRingRef = useRef<THREE.Mesh>(null);
  const innerRingRef = useRef<THREE.Mesh>(null);
  const pulseRingRef = useRef<THREE.Mesh>(null);
  const particlesRef = useRef<THREE.Points>(null);

  const particlePositions = useMemo(() => {
    const count = 180;
    const arr = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const theta = (i / count) * Math.PI * 2 * 3;
      const phi = Math.acos(1 - (2 * (i + 0.5)) / count);
      const r = 2.05 + (i % 5) * 0.11;
      arr[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      arr[i * 3 + 1] = r * Math.cos(phi);
      arr[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    return arr;
  }, []);

  useFrame((state, delta) => {
    const t = state.clock.getElapsedTime();
    const speedBoost = 1 + anomalyLevel * 1.8;

    if (groupRef.current) {
      groupRef.current.rotation.y += delta * 0.18 * speedBoost;
      const targetX = state.pointer.y * 0.25 + scrollProgress * 0.4;
      const targetZ = -state.pointer.x * 0.18;
      groupRef.current.rotation.x = THREE.MathUtils.lerp(groupRef.current.rotation.x, targetX, 0.05);
      groupRef.current.rotation.z = THREE.MathUtils.lerp(groupRef.current.rotation.z, targetZ, 0.05);
    }

    if (outerRingRef.current) {
      outerRingRef.current.rotation.z += delta * 0.28 * speedBoost;
      outerRingRef.current.rotation.x = Math.PI / 3 + Math.sin(t * 0.4) * 0.08;
    }

    if (innerRingRef.current) {
      innerRingRef.current.rotation.y -= delta * 0.42 * speedBoost;
      innerRingRef.current.rotation.z -= delta * 0.18;
    }

    if (pulseRingRef.current) {
      const s = 1 + (Math.sin(t * (2.5 + anomalyLevel * 5)) * 0.5 + 0.5) * (0.08 + anomalyLevel * 0.25);
      pulseRingRef.current.scale.set(s, s, s);
      const mat = pulseRingRef.current.material as THREE.MeshBasicMaterial;
      mat.opacity = 0.18 + anomalyLevel * 0.55;
    }

    if (particlesRef.current) {
      particlesRef.current.rotation.y -= delta * 0.12 * speedBoost;
    }
  });

  const accentColor = anomalyLevel > 0.35 ? '#D94B4B' : '#C8A96A';

  return (
    <group ref={groupRef}>
      {/* Inner Obsidian-Emerald Core */}
      <mesh>
        <icosahedronGeometry args={[1.05, 1]} />
        <meshStandardMaterial
          color="#0B1A15"
          emissive={anomalyLevel > 0.35 ? '#5c1414' : '#0f3628'}
          emissiveIntensity={0.7 + anomalyLevel * 1.1}
          roughness={0.22}
          metalness={0.88}
          flatShading
        />
      </mesh>

      {/* Geodesic Gold Wireframe Globe */}
      <mesh>
        <icosahedronGeometry args={[1.48, 2]} />
        <meshBasicMaterial
          color="#C8A96A"
          wireframe
          transparent
          opacity={0.34 + anomalyLevel * 0.12}
        />
      </mesh>

      {/* Horological Gimbal Bezel Ring 1 */}
      <mesh ref={outerRingRef}>
        <torusGeometry args={[1.92, 0.022, 16, 120]} />
        <meshStandardMaterial
          color="#C8A96A"
          emissive="#8a6c34"
          emissiveIntensity={0.35}
          metalness={0.95}
          roughness={0.2}
        />
      </mesh>

      {/* Horological Gimbal Bezel Ring 2 */}
      <mesh ref={innerRingRef} rotation={[Math.PI / 2.2, 0.4, 0]}>
        <torusGeometry args={[1.68, 0.015, 16, 100]} />
        <meshStandardMaterial
          color={accentColor}
          emissive={accentColor}
          emissiveIntensity={0.45 + anomalyLevel * 0.8}
          metalness={0.9}
          roughness={0.25}
        />
      </mesh>

      {/* Threat Pulse Equatorial Halo */}
      <mesh ref={pulseRingRef} rotation={[Math.PI / 2, 0, 0]}>
        <ringGeometry args={[2.12, 2.18, 96]} />
        <meshBasicMaterial color={accentColor} side={THREE.DoubleSide} transparent opacity={0.3} />
      </mesh>

      {/* Orbiting Data Packet Constellation */}
      <points ref={particlesRef}>
        <bufferGeometry>
          <bufferAttribute
            attach="attributes-position"
            count={particlePositions.length / 3}
            array={particlePositions}
            itemSize={3}
          />
        </bufferGeometry>
        <pointsMaterial
          size={0.045}
          color={anomalyLevel > 0.35 ? '#D94B4B' : '#DFC48D'}
          transparent
          opacity={0.85}
          sizeAttenuation
        />
      </points>
    </group>
  );
};

export const ChronoThreatCore3D: React.FC<CoreProps> = ({ anomalyLevel, scrollProgress }) => {
  return (
    <div className="h-full w-full">
      <Canvas camera={{ position: [0, 0.2, 5.6], fov: 42 }} dpr={[1, 2]}>
        <ambientLight intensity={0.45} />
        <pointLight position={[5, 5, 5]} intensity={1.8} color="#DFC48D" />
        <pointLight position={[-5, -3, 3]} intensity={1.1} color={anomalyLevel > 0.35 ? '#D94B4B' : '#256D52'} />
        <TourbillonCore anomalyLevel={anomalyLevel} scrollProgress={scrollProgress} />
      </Canvas>
    </div>
  );
};
