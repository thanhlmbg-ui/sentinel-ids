import { QueryClientProvider } from "@tanstack/react-query"
import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import { createBrowserRouter, RouterProvider } from "react-router"
import { Toaster } from "sonner"
import { queryClient, routes } from "./app"
import { TipProvider } from "./components/ui"
import { AuthProvider } from "./lib/auth"
import { ThemeProvider, useTheme } from "./lib/theme"
import "./index.css"

const router = createBrowserRouter(routes)
const Toasts = () => <Toaster theme={useTheme().theme} position="bottom-right" richColors closeButton />
createRoot(document.getElementById("root")!).render(
  <StrictMode><ThemeProvider><QueryClientProvider client={queryClient}><AuthProvider><TipProvider delayDuration={250}><RouterProvider router={router} /><Toasts /></TipProvider></AuthProvider></QueryClientProvider></ThemeProvider></StrictMode>,
)
