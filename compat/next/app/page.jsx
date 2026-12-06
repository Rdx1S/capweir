'use client';
// The same page as ../../app/page.ts, which the test copies here as JavaScript.
import { useEffect } from 'react';
import { install } from './signer-page.js';

export default function Page() {
  useEffect(() => install({}), []);
  return <p>compact signer</p>;
}
