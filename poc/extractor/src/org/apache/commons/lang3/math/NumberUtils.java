package org.apache.commons.lang3.math;
/** Shim: FlowFeature chỉ dùng hàm này cho phần GUI. */
public class NumberUtils { public static Number createNumber(String s) { return Double.valueOf(s); } }
